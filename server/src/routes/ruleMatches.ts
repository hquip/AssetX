import crypto from 'node:crypto';
import type { FastifyInstance, FastifyRequest } from 'fastify';
import { z } from 'zod';
import { requireAuth, requireIngestToken } from '../auth';
import { db } from '../db';
import { executeIntelligenceRows } from '../lib/bulkIntelligence';
import { toJsonText } from '../lib/intelligence';
import { allowedVendorIds } from '../lib/vendorScope';
import { extractCloudCredentials } from '../lib/cloudCredentials';
import {
  deriveHaeRuleKey,
  exportHaeRules,
  getHaeRuleByKey,
  getHaeRuleManifest,
} from '../lib/rules';

const MAX_MATCHES = 5_000;
const MAX_MATCHED_VALUE = 10 * 1_024 * 1_024;
const MAX_CONTEXT_BYTES = 64 * 1_024;
const MAX_METADATA_BYTES = 64 * 1_024;
const MAX_RAW_BYTES = 256 * 1_024;
const PROTECTED_PLACEHOLDER = '[敏感信息已隐藏]';

// HaE's `sensitive` field means case-sensitive matching. Privacy protection is a
// separate platform concern derived from the rule identity. A missing rule fails closed.
const PROTECTED_RULE_SQL = `CASE
  WHEN r.id IS NULL THEN 1
  WHEN lower(trim(COALESCE(r.group_name,m.group_name)))='sensitive information' THEN 1
  WHEN lower(trim(COALESCE(r.group_name,m.group_name)))='basic information'
    AND lower(trim(COALESCE(r.name,m.rule_name))) IN (
      'email','chinese idcard','chinese mobile number'
    ) THEN 1
  WHEN instr(lower(COALESCE(r.name,m.rule_name)),'password')>0
    OR instr(lower(COALESCE(r.name,m.rule_name)),'passwd')>0
    OR instr(lower(COALESCE(r.name,m.rule_name)),'authorization')>0
    OR instr(lower(COALESCE(r.name,m.rule_name)),'credential')>0
    OR instr(lower(COALESCE(r.name,m.rule_name)),'access key')>0
    OR instr(lower(COALESCE(r.name,m.rule_name)),'secret key')>0
    OR instr(lower(COALESCE(r.name,m.rule_name)),'api key')>0
    OR instr(lower(COALESCE(r.name,m.rule_name)),'private key')>0
    OR instr(lower(COALESCE(r.name,m.rule_name)),'cloud key')>0
    OR instr(lower(COALESCE(r.name,m.rule_name)),'wecom key')>0
    OR instr(lower(COALESCE(r.name,m.rule_name)),'secret')>0
    OR instr(lower(COALESCE(r.name,m.rule_name)),'token')>0
    OR instr(lower(COALESCE(r.name,m.rule_name)),'jdbc')>0
    OR instr(lower(COALESCE(r.name,m.rule_name)),'user identity')>0
    OR instr(lower(COALESCE(r.name,m.rule_name)),'userinfo')>0
    OR instr(lower(COALESCE(r.name,m.rule_name)),'username')>0
    OR instr(lower(COALESCE(r.name,m.rule_name)),'mobile')>0
    OR instr(lower(COALESCE(r.name,m.rule_name)),'phone')>0
    OR instr(lower(COALESCE(r.name,m.rule_name)),'email')>0
    OR instr(lower(COALESCE(r.name,m.rule_name)),'idcard')>0
    OR instr(lower(COALESCE(r.name,m.rule_name)),'id card')>0
    OR instr(lower(COALESCE(r.name,m.rule_name)),'identity card')>0
    OR instr(lower(COALESCE(r.name,m.rule_name)),'sensitive field')>0
  THEN 1 ELSE 0 END`;

const Source = z
  .string()
  .trim()
  .min(1)
  .max(64)
  .regex(/^[a-zA-Z0-9._-]+$/)
  .transform((value) => value.toLowerCase());

const OptionalObservedAt = z
  .union([z.string().trim().min(1).max(64), z.number().finite()])
  .optional()
  .transform((value, ctx) => {
    if (value === undefined) return undefined;
    const milliseconds =
      typeof value === 'number' && Math.abs(value) < 10_000_000_000 ? value * 1_000 : value;
    const date = new Date(milliseconds);
    if (Number.isNaN(date.getTime())) {
      ctx.addIssue({ code: z.ZodIssueCode.custom, message: 'observed_at 必须是有效时间' });
      return z.NEVER;
    }
    return date.toISOString();
  });

function jsonBytes(value: unknown): number {
  if (value === undefined || value === null) return 0;
  try {
    return Buffer.byteLength(JSON.stringify(value), 'utf8');
  } catch {
    return Number.POSITIVE_INFINITY;
  }
}

const RuleMatchInput = z
  .object({
    rule_key: z.string().trim().min(1).max(256).optional(),
    group: z.string().trim().min(1).max(256).optional(),
    group_name: z.string().trim().min(1).max(256).optional(),
    name: z.string().trim().min(1).max(256).optional(),
    rule_name: z.string().trim().min(1).max(256).optional(),
    asset_id: z.coerce.number().int().positive().optional(),
    task_id: z.coerce.number().int().positive().optional(),
    host: z.string().trim().min(1).max(512).optional(),
    url: z.string().trim().min(1).max(8_192).optional(),
    ip: z.string().trim().min(1).max(64).optional(),
    scope: z.string().trim().max(128).optional(),
    source: Source.optional(),
    matched_value: z.string().min(1).max(MAX_MATCHED_VALUE)
      .refine(value => Buffer.byteLength(value, 'utf8') <= MAX_MATCHED_VALUE,
        { message: 'matched_value exceeds 10 MiB' }),
    context: z.unknown().optional(),
    observed_at: OptionalObservedAt,
    metadata: z.unknown().optional(),
    raw: z.unknown().optional(),
  })
  .superRefine((match, ctx) => {
    const group = match.group_name ?? match.group;
    const name = match.rule_name ?? match.name;
    if (!match.rule_key && (!group || !name)) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ['rule_key'],
        message: 'rule_key 或 group+name 至少提供一组',
      });
    }
    if (match.group && match.group_name && match.group !== match.group_name) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ['group_name'],
        message: 'group 字段冲突',
      });
    }
    if (match.name && match.rule_name && match.name !== match.rule_name) {
      ctx.addIssue({ code: z.ZodIssueCode.custom, path: ['rule_name'], message: 'name 字段冲突' });
    }
    if (!match.asset_id && !match.host && !match.url && !match.ip) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ['asset_id'],
        message: 'asset_id、host、url 或 ip 至少提供一个',
      });
    }
    const limits: Array<[keyof typeof match, unknown, number]> = [
      ['context', match.context, MAX_CONTEXT_BYTES],
      ['metadata', match.metadata, MAX_METADATA_BYTES],
      ['raw', match.raw, MAX_RAW_BYTES],
    ];
    for (const [field, value, maximum] of limits) {
      if (jsonBytes(value) > maximum) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: [field],
          message: `${String(field)} 过大`,
        });
      }
    }
  });

const RuleMatchesBody = z.object({
  source: Source.optional(),
  matches: z.array(RuleMatchInput).max(MAX_MATCHES),
});

const ExportQuery = z.object({
  format: z.enum(['hae-yaml', 'json']).default('hae-yaml'),
});

const BooleanQuery = z.preprocess((value) => {
  if (value === undefined) return undefined;
  if (value === true || value === 'true' || value === '1') return true;
  if (value === false || value === 'false' || value === '0') return false;
  return value;
}, z.boolean());

export const RuleMatchesQuery = z.object({
  page: z.coerce.number().int().min(1).max(1_000_000).default(1),
  size: z.coerce.number().int().min(1).max(200).default(50),
  q: z.string().trim().max(2_048).optional(),
  source: Source.optional(),
  rule_key: z.string().trim().min(1).max(256).optional(),
  group: z.string().trim().min(1).max(256).optional(),
  name: z.string().trim().min(1).max(256).optional(),
  host: z.string().trim().min(1).max(512).optional(),
  url: z.string().trim().min(1).max(8_192).optional(),
  ip: z.string().trim().min(1).max(64).optional(),
  asset_id: z.coerce.number().int().positive().optional(),
  task_id: z.coerce.number().int().positive().optional(),
  sensitive: BooleanQuery.optional(),
  protected: BooleanQuery.optional(),
  from: OptionalObservedAt,
  to: OptionalObservedAt,
});

type AssetLocator = {
  id: number;
  host: string | null;
  url: string | null;
  ip: string | null;
};

type ResolvedMatch = {
  assetId: number | null;
  taskId: number | null;
  host: string | null;
  url: string | null;
  ip: string | null;
  unresolvedAssetId: number | null;
  unresolvedTaskId: number | null;
};

function parseJson(value: unknown): unknown {
  if (typeof value !== 'string' || value === '') return value;
  try {
    return JSON.parse(value);
  } catch {
    return value;
  }
}

function requestRole(req: FastifyRequest): string {
  return String((req as any).user?.role || 'viewer');
}

/**
 * Converts a joined rule-match row to an API value. raw is intentionally never selected or returned.
 * Missing rule definitions fail closed as protected so an orphaned match cannot expose a secret.
 */
export function decorateRuleMatch(row: Record<string, any>, role: string): Record<string, any> {
  const sensitive = Boolean(row.sensitive);
  const protectedMatch = Boolean(row.protected);
  const metadata = parseJson(row.metadata);
  const ip =
    metadata && typeof metadata === 'object' && !Array.isArray(metadata)
      ? String((metadata as Record<string, unknown>).locator_ip || '') || null
      : null;
  const decorated: Record<string, any> = {
    ...row,
    group_name: row.resolved_group_name || row.group_name,
    rule_name: row.resolved_rule_name || row.rule_name,
    sensitive,
    case_sensitive: sensitive,
    protected: protectedMatch,
    ip,
    context: parseJson(row.context),
    metadata,
  };
  delete decorated.resolved_group_name;
  delete decorated.resolved_rule_name;
  delete decorated.raw;

  if (protectedMatch && !['admin', 'operator'].includes(role)) {
    decorated.matched_value = PROTECTED_PLACEHOLDER;
    delete decorated.context;
    delete decorated.metadata;
  }
  return decorated;
}

export const RULE_MATCH_SELECT = `
  m.id,m.asset_id,m.rule_id,m.rule_key,m.group_name,m.rule_name,m.source,m.task_id,
  m.host,m.url,m.scope,m.matched_value,m.context,m.observed_at,m.metadata,
  COALESCE(r.group_name,m.group_name) AS resolved_group_name,
  COALESCE(r.name,m.rule_name) AS resolved_rule_name,
  r.color,r.scope AS rule_scope,r.engine,COALESCE(r.sensitive,0) AS sensitive,
  ${PROTECTED_RULE_SQL} AS protected
`;

// 无过滤的默认列表，total 就是全表行数。COUNT(*) 没有捷径 —— 再窄的索引也得扫完 693 万条
// 条目，生产实测冷缓存 5.7s、热缓存 269ms，而列表本身走时间序索引只要 1.3ms，全部时间都耗在它上面。
//
// 这个数字在界面上只是「共 N 条」，不需要强实时，于是按 lib/entityCounts.ts 同样的
// stale-while-revalidate 处理：冷启动算一次，之后读内存；过期后先返回旧值、把重算丢到响应之后。
//
// 刻意不在上报接口里 invalidate：HaE 命中是高频写入（这张表就是这么涨到 693 万的），
// 一写就失效会让缓存长期处于冷态，每个请求都去付那 5.7s —— 比不缓存还糟。
// 代价只是「共 N 条」最多陈旧 TTL_MS，而带过滤的计数仍然实时。
const TOTAL_TTL_MS = 30_000;
let totalCache: { at: number; value: number } | null = null;
let totalRefreshing = false;

async function countAllMatches(): Promise<number> {
  return Number(
    (
      (await db.prepare('SELECT COUNT(*) AS total FROM hae_rule_matches').get()) as {
        total: number;
      }
    ).total,
  );
}

async function cachedTotalMatches(): Promise<number> {
  const now = Date.now();
  if (!totalCache) {
    totalCache = { at: now, value: await countAllMatches() };
    return totalCache.value;
  }
  if (now - totalCache.at >= TOTAL_TTL_MS && !totalRefreshing) {
    totalRefreshing = true;
    setImmediate(async () => {
      try {
        totalCache = { at: Date.now(), value: await countAllMatches() };
      } catch {
        /* 重算失败则保留旧值，下次请求再试 */
      } finally {
        totalRefreshing = false;
      }
    });
  }
  return totalCache.value;
}

function normalizeHost(value: string | undefined): string | null {
  return value?.trim().toLowerCase() || null;
}

function normalizeUrl(value: string | undefined): string | null {
  return value?.trim() || null;
}

function hostFromUrl(value: string | null): string | null {
  if (!value) return null;
  try {
    return new URL(value).hostname.toLowerCase() || null;
  } catch {
    return null;
  }
}

async function resolveAsset(match: z.infer<typeof RuleMatchInput>): Promise<AssetLocator | null> {
  let asset: AssetLocator | undefined;
  if (match.asset_id) {
    asset = (await db
      .prepare('SELECT id,host,url,ip FROM assets_visible WHERE id=?')
      .get(match.asset_id)) as AssetLocator | undefined;
  }
  if (!asset && match.url) {
    asset = (await db
      .prepare(
        `
      SELECT id,host,url,ip FROM assets_visible WHERE md5(url)=md5(?) AND url=?
      ORDER BY last_seen DESC,id DESC LIMIT 1
    `,
      )
      .get(match.url, match.url)) as AssetLocator | undefined;
  }
  const lookupHost = normalizeHost(match.host) || hostFromUrl(normalizeUrl(match.url));
  if (!asset && lookupHost) {
    asset = (await db
      .prepare(
        `
      SELECT id,host,url,ip FROM assets_visible WHERE lower(host)=?
      ORDER BY CASE WHEN url IS NOT NULL THEN 1 ELSE 0 END DESC,last_seen DESC,id DESC LIMIT 1
    `,
      )
      .get(lookupHost)) as AssetLocator | undefined;
  }
  if (!asset && match.ip) {
    asset = (await db
      .prepare(
        `
      SELECT id,host,url,ip FROM assets_visible WHERE ip=?
      ORDER BY CASE WHEN host IS NOT NULL THEN 1 ELSE 0 END DESC,last_seen DESC,id DESC LIMIT 1
    `,
      )
      .get(match.ip)) as AssetLocator | undefined;
  }
  return asset ?? null;
}

async function resolveMatch(
  match: z.infer<typeof RuleMatchInput>,
  source: string,
  assetCache?: Map<string, AssetLocator | null>,
): Promise<ResolvedMatch> {
  const assetKey = JSON.stringify([match.asset_id ?? null, match.url ?? '', match.host ?? '', match.ip ?? '']);
  let asset: AssetLocator | null;
  if (assetCache?.has(assetKey)) {
    asset = assetCache.get(assetKey)!;
  } else {
    asset = await resolveAsset(match);
    assetCache?.set(assetKey, asset);
  }
  const task = match.task_id
    ? ((await db
        .prepare('SELECT id FROM tasks WHERE id=? AND source=?')
        .get(match.task_id, source)) as { id: number } | undefined)
    : undefined;
  return {
    assetId: asset?.id ?? null,
    taskId: task?.id ?? null,
    host:
      normalizeHost(match.host) ||
      normalizeHost(asset?.host ?? undefined) ||
      hostFromUrl(normalizeUrl(match.url)),
    url: normalizeUrl(match.url) || normalizeUrl(asset?.url ?? undefined),
    ip: match.ip?.trim() || asset?.ip || null,
    unresolvedAssetId: match.asset_id && !asset ? match.asset_id : null,
    unresolvedTaskId: match.task_id && !task ? match.task_id : null,
  };
}

function mergeMetadata(value: unknown, resolved: ResolvedMatch): Record<string, unknown> | null {
  let metadata: Record<string, unknown> = {};
  if (value !== undefined && value !== null) {
    metadata =
      value && typeof value === 'object' && !Array.isArray(value)
        ? { ...(value as Record<string, unknown>) }
        : { value };
  }
  delete metadata.locator_ip;
  delete metadata.locator_asset_id;
  delete metadata.locator_task_id;
  if (resolved.ip) metadata.locator_ip = resolved.ip;
  if (resolved.unresolvedAssetId) metadata.locator_asset_id = resolved.unresolvedAssetId;
  if (resolved.unresolvedTaskId) metadata.locator_task_id = resolved.unresolvedTaskId;
  return Object.keys(metadata).length ? metadata : null;
}

function textValue(value: unknown, maxBytes: number): string {
  if (value === undefined || value === null) return '';
  if (typeof value === 'string') return value;
  return toJsonText(value, maxBytes) || '';
}

function matchDedupKey(
  match: z.infer<typeof RuleMatchInput>,
  ruleKey: string,
  source: string,
): string {
  // Only reporter-supplied locators participate in identity. Database enrichment can
  // change later (for example, an IP-only match may gain an asset), but must not duplicate it.
  const reportedUrl = normalizeUrl(match.url);
  const identity = [
    ruleKey,
    source,
    match.asset_id ?? null,
    match.task_id ?? null,
    normalizeHost(match.host) || hostFromUrl(reportedUrl),
    reportedUrl,
    match.ip?.trim() || null,
    match.scope || '',
    match.matched_value,
  ];
  return crypto.createHash('sha256').update(JSON.stringify(identity)).digest('hex');
}

function sameRuleIdentity(left: string, right: string): boolean {
  return (
    left.normalize('NFKC').trim().toLowerCase() === right.normalize('NFKC').trim().toLowerCase()
  );
}

async function joinedMatchById(id: number): Promise<Record<string, any> | undefined> {
  return (await db
    .prepare(
      `
    SELECT ${RULE_MATCH_SELECT}
    FROM hae_rule_matches m LEFT JOIN hae_rules r ON r.id=m.rule_id
    WHERE m.id=?
  `,
    )
    .get(id)) as Record<string, any> | undefined;
}

export default async function ruleMatchRoutes(app: FastifyInstance) {
  // 先把总数算出来，免得第一个访问者独自承担冷缓存那 5.7s。丢进 setImmediate 不拖慢 listen。
  setImmediate(async () => {
    try {
      await cachedTotalMatches();
    } catch {
      /* 失败就让首个请求再试一次 */
    }
  });

  app.get('/api/v1/rules/manifest', { preHandler: requireIngestToken }, async () => {
    const manifest = (await getHaeRuleManifest()) as Record<string, any>;
    const sets = Array.isArray(manifest.sets)
      ? (manifest.sets as Array<Record<string, unknown>>)
      : [];
    const effectiveChecksums = sets
      .map((set) => String(set.effective_checksum || ''))
      .filter(Boolean);
    const checksum =
      effectiveChecksums.length === 1
        ? effectiveChecksums[0]
        : crypto.createHash('sha256').update(JSON.stringify(effectiveChecksums)).digest('hex');
    const effectiveUpdatedAt =
      sets
        .map((set) => String(set.effective_updated_at || ''))
        .filter(Boolean)
        .sort()
        .at(-1) || '';
    const exportedYAML = (await exportHaeRules('yaml')).content;
    const contentChecksum = crypto.createHash('sha256').update(exportedYAML, 'utf8').digest('hex');
    return {
      version: effectiveUpdatedAt || `sha256:${checksum.slice(0, 16)}`,
      checksum,
      content_checksum: contentChecksum,
      count: Number(manifest.totals?.rules || 0),
    };
  });

  app.get('/api/v1/rules/export', { preHandler: requireIngestToken }, async (req, reply) => {
    const query = ExportQuery.parse(req.query || {});
    const exported = await exportHaeRules(query.format === 'hae-yaml' ? 'yaml' : 'json');
    reply.header('content-disposition', `attachment; filename="${exported.filename}"`);
    return reply.type(exported.contentType).send(exported.content);
  });

  app.post('/api/v1/rule-matches', { preHandler: requireIngestToken }, async (req, reply) => {
    const body = RuleMatchesBody.parse(req.body || {});
    const token: any = (req as any).ingestToken;
    const parsedTokenSource = Source.safeParse(token.source);
    if (!parsedTokenSource.success) {
      req.log.error({ tokenId: token.id }, 'ingest token has an invalid source binding');
      return reply.code(403).send({ error: 'invalid ingest token source' });
    }
    const source = parsedTokenSource.data;
    if (body.source && body.source !== source) {
      return reply.code(403).send({ error: 'source does not match ingest token' });
    }
    if (body.matches.some((match) => match.source && match.source !== source)) {
      return reply.code(403).send({ error: 'match source does not match ingest token' });
    }

    let inserted = 0;
    let updated = 0;
    let skipped = 0;
    const now = new Date().toISOString();
    await db.transaction(async () => {
      // Many matches share a rule and page. Reuse lookups only within this
      // request/transaction, where neither rules nor assets are modified.
      const ruleCache = new Map<string, any>();
      const assetCache = new Map<string, AssetLocator | null>();
      await db.prepare('SELECT pg_advisory_xact_lock(1146568712)').get();
      const candidates: any[]=[];
      for (const match of body.matches) {
        const groupName = match.group_name ?? match.group;
        const ruleName = match.rule_name ?? match.name;
        const requestedRuleKey = match.rule_key || deriveHaeRuleKey(groupName!, ruleName!);
        if (!ruleCache.has(requestedRuleKey))
          ruleCache.set(requestedRuleKey, await getHaeRuleByKey(requestedRuleKey));
        const rule = ruleCache.get(requestedRuleKey);
        if (!rule) {
          skipped += 1;
          continue;
        }
        if (groupName && !sameRuleIdentity(rule.group_name, groupName)) {
          skipped += 1;
          continue;
        }
        if (ruleName && !sameRuleIdentity(rule.name, ruleName)) {
          skipped += 1;
          continue;
        }

        const normalizedRuleName = String(rule.name).trim().toLowerCase();
        if (normalizedRuleName === 'linkfinder' || normalizedRuleName === 'all url') {
          skipped += 1;
          continue;
        }
        const credentialValues = String(rule.name).trim().toLowerCase()==='cloud key' ? extractCloudCredentials(match.matched_value) : null;
        if (credentialValues && credentialValues.length===0) { skipped+=1;continue; }
        const resolved = await resolveMatch(match, source, assetCache);
        const observedAt = match.observed_at || now;
        const context = textValue(match.context, MAX_CONTEXT_BYTES);
        const matchedMetadata = mergeMetadata(match.metadata, resolved);
        const metadata = toJsonText(credentialValues ? {...matchedMetadata,credential_value_matched:true,credential_kinds:[...new Set(credentialValues.map(item=>item.kind))],credential_validation:'literal_only'} : matchedMetadata, MAX_METADATA_BYTES);
        const raw = toJsonText(match.raw, MAX_RAW_BYTES);
        const dedupKey = matchDedupKey(match, rule.rule_key, source);
        candidates.push({match,rule,resolved,observedAt,context,metadata,raw,dedupKey});
      }

      const uniqueKeys=[...new Set(candidates.map(row=>row.dedupKey))];
      const existingRows=uniqueKeys.length ? await db.prepare(`SELECT id,asset_id,rule_id,task_id,context,observed_at,metadata,raw,dedup_key FROM hae_rule_matches WHERE dedup_key IN (${uniqueKeys.map(()=>'?').join(',')})`).all(...uniqueKeys) : [];
      const byKey=new Map<string,any>(existingRows.map((row:any)=>[row.dedup_key,row]));
      const inserts: unknown[][]=[];
      const updates=new Map<number,unknown[]>();
      for(const {match,rule,resolved,observedAt,context,metadata,raw,dedupKey} of candidates){
        const existing=byKey.get(dedupKey);
        if(!existing){
          inserts.push([resolved.assetId,rule.id,rule.rule_key,rule.group_name,rule.name,source,resolved.taskId,resolved.host,resolved.url,match.scope||'',match.matched_value,context,observedAt,metadata,raw,dedupKey]);
          byKey.set(dedupKey,{id:-inserts.length,asset_id:resolved.assetId,rule_id:rule.id,task_id:resolved.taskId,context,observed_at:observedAt,metadata,raw});
          inserted++;continue;
        }
        const incomingIsCurrent=observedAt>=String(existing.observed_at);
        const next={assetId:resolved.assetId??existing.asset_id,ruleId:rule.id,taskId:resolved.taskId??existing.task_id,context:incomingIsCurrent?context:existing.context,observedAt:incomingIsCurrent?observedAt:existing.observed_at,metadata:incomingIsCurrent?metadata:existing.metadata,raw:incomingIsCurrent?raw:existing.raw};
        const changed=Number(next.assetId??0)!==Number(existing.asset_id??0)||Number(next.ruleId??0)!==Number(existing.rule_id??0)||Number(next.taskId??0)!==Number(existing.task_id??0)||next.context!==existing.context||next.observedAt!==existing.observed_at||next.metadata!==existing.metadata||next.raw!==existing.raw;
        if(!changed){skipped++;continue;}
        if(Number(existing.id)<0){
          const row=inserts[-Number(existing.id)-1];row[0]=next.assetId;row[1]=next.ruleId;row[6]=next.taskId;row[11]=next.context;row[12]=next.observedAt;row[13]=next.metadata;row[14]=next.raw;
        }else updates.set(Number(existing.id),[next.assetId,next.ruleId,next.taskId,next.context,next.observedAt,next.metadata,next.raw,existing.id]);
        byKey.set(dedupKey,{...existing,asset_id:next.assetId,rule_id:next.ruleId,task_id:next.taskId,context:next.context,observed_at:next.observedAt,metadata:next.metadata,raw:next.raw});updated++;
      }
      await executeIntelligenceRows(`
        INSERT INTO hae_rule_matches(
          asset_id,rule_id,rule_key,group_name,rule_name,source,task_id,host,url,scope,
          matched_value,context,observed_at,metadata,raw,dedup_key
        ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
      `,inserts,row=>String(row[15]));
      await executeIntelligenceRows(`UPDATE hae_rule_matches AS stored SET asset_id=batch.asset_id,rule_id=batch.rule_id,task_id=batch.task_id,context=batch.context,observed_at=batch.observed_at,metadata=batch.metadata,raw=batch.raw FROM (VALUES (?::bigint,?::bigint,?::bigint,?::text,?::text,?::text,?::text,?::bigint)) AS batch(asset_id,rule_id,task_id,context,observed_at,metadata,raw,id) WHERE stored.id=batch.id`,[...updates.values()],row=>String(row[7]));

    });

    return { inserted, updated, skipped, total: body.matches.length };
  });

  app.get('/api/rule-matches', { preHandler: requireAuth }, queryRuleMatches);
}


export async function queryRuleMatches(req: FastifyRequest, _reply?: unknown, includeTotal = true) {
  const query = RuleMatchesQuery.parse(req.query || {});
  const role = requestRole(req);
  const conditions: string[] = [];
  const params: Array<string | number> = [];
  // hae_rules 是 LEFT JOIN，不会增减行数 —— COUNT(*) 只有在 WHERE 真的引用了 r.* 时才需要它。
  // 白挂着会让 SQLite 放弃窄索引、改走 SCAN m + 逐行主键回查：693 万行实测，不带 JOIN 的
  // COUNT 是 269ms，带上它就成了列表那 100 秒里的一半。下面三处引用 r.* 的地方负责置位。
  let needsRuleJoin = false;
  // 受限账号按 assets 反查归属。这里用 JOIN 而不是 vendorScopeSub 的 IN (SELECT ...)：
  // 44.3 万行命中表上实测 COUNT 114ms / 取 50 条 108ms，IN 子查询是 449ms / 262ms。
  // asset_id 是指向 assets 主键的多对一，JOIN 不会增行，语义与加一个 WHERE 条件等价。
  // 代价是 asset_id IS NULL 的命中（全库 611 条、0.14%）对受限账号不可见 —— 无法判定
  // 归属的东西本就不该放行。
  const scopeIds = await allowedVendorIds(req);
  const assetJoin = scopeIds === null ? '' : 'JOIN assets_visible ra ON ra.id=m.asset_id';
  if (scopeIds !== null) {
    conditions.push(
      scopeIds.length ? `ra.vendor_id IN (${scopeIds.map(() => '?').join(',')})` : '0=1',
    );
    params.push(...scopeIds);
  }
  if (query.source) {
    conditions.push('m.source=?');
    params.push(query.source);
  }
  if (query.rule_key) {
    conditions.push('m.rule_key=?');
    params.push(query.rule_key);
  }
  if (query.group) {
    conditions.push('m.group_name=?');
    params.push(query.group);
  }
  if (query.name) {
    conditions.push('m.rule_name=?');
    params.push(query.name);
  }
  if (query.host) {
    conditions.push('lower(m.host)=?');
    params.push(query.host.toLowerCase());
  }
  if (query.url) {
    conditions.push('m.url=?');
    params.push(query.url);
  }
  if (query.asset_id) {
    conditions.push('m.asset_id=?');
    params.push(query.asset_id);
  }
  if (query.task_id) {
    conditions.push('m.task_id=?');
    params.push(query.task_id);
  }
  if (query.sensitive !== undefined) {
    conditions.push('COALESCE(r.sensitive,0)=?');
    params.push(query.sensitive ? 1 : 0);
    needsRuleJoin = true;
  }
  if (query.protected !== undefined) {
    conditions.push(`${PROTECTED_RULE_SQL}=?`);
    params.push(query.protected ? 1 : 0);
    needsRuleJoin = true; // PROTECTED_RULE_SQL 读 r.id / r.group_name / r.name
  }
  if (query.from) {
    conditions.push('m.observed_at>=?');
    params.push(query.from);
  }
  if (query.to) {
    conditions.push('m.observed_at<=?');
    params.push(query.to);
  }
  if (query.ip) {
    conditions.push(
      `CASE WHEN json_valid(m.metadata) THEN json_extract(m.metadata,'$.locator_ip') END=?`,
    );
    params.push(query.ip);
  }
  if (query.q) {
    const pattern = `%${query.q}%`;
    // 只有 admin/operator 能按受保护规则的命中值搜索；其余角色那道门也是 PROTECTED_RULE_SQL。
    const canSearchProtectedValue = ['admin', 'operator'].includes(role);
    if (!canSearchProtectedValue) needsRuleJoin = true;
    conditions.push(`(
      m.rule_key LIKE ? OR m.group_name LIKE ? OR m.rule_name LIKE ? OR m.host LIKE ? OR
      m.url LIKE ? OR (${canSearchProtectedValue ? '1=1' : `${PROTECTED_RULE_SQL}=0`} AND m.matched_value LIKE ?)
    )`);
    params.push(pattern, pattern, pattern, pattern, pattern, pattern);
  }
  const where = conditions.length ? conditions.join(' AND ') : '1=1';
  const ruleJoin = 'LEFT JOIN hae_rules r ON r.id=m.rule_id';
  // 受限账号的 conditions 一定非空（上面塞了 vendor 条件），不会误命中全库那个缓存计数。
  const total = !includeTotal ? null :
    conditions.length === 0
      ? await cachedTotalMatches()
      : Number(
          (
            (await db
              .prepare(
                `
        SELECT COUNT(*) AS total
        FROM hae_rule_matches m ${assetJoin} ${needsRuleJoin ? ruleJoin : ''}
        WHERE ${where}
      `,
              )
              .get(...params)) as { total: number }
          ).total,
        );
  // 这一条必须留着 JOIN：RULE_MATCH_SELECT 要取 r.color / r.engine 等列。
  // 排序走 idx_hae_rule_matches_time(observed_at DESC, id DESC)，LIMIT 提前终止后只回表 size 行。
  const rows = (await db
    .prepare(
      `
    SELECT ${RULE_MATCH_SELECT}
    FROM hae_rule_matches m ${assetJoin} ${ruleJoin}
    WHERE ${where}
    ORDER BY m.observed_at DESC,m.id DESC
    LIMIT ? OFFSET ?
  `,
    )
    .all(...params, query.size + (includeTotal ? 0 : 1), (query.page - 1) * query.size)) as Array<Record<string, any>>;
  return {
    items: rows.slice(0, query.size).map((row) => decorateRuleMatch(row, role)),
    has_more: total === null ? rows.length > query.size : query.page * query.size < total,
    total_exact: total !== null,
    total,
    page: query.page,
    size: query.size,
  };
}
