import { db } from '../db';
import { staticResourceKey } from './assetQuality';
import { executeIntelligenceRows } from './bulkIntelligence';
import { enqueueJavascriptQuality } from './javascriptQualityStore';
import type { NormalizedAsset } from './normalize';
import { mergeReviewedRisk } from './riskPolicy';
import { scopeDomain } from './scopeDomain';
import {
  buildObservationSnapshot,
  diffObservations,
  extractIntelligence,
  observationHash,
  toJsonText,
  toJsonValueText,
  type ObservationSnapshot,
} from './intelligence';

const J = (v: any, maxBytes?: number): string | null => toJsonText(v, maxBytes);
const num = (v: any): number | null => (v === null || v === undefined ? null : Number(v));
const RISK_WEIGHT: Record<string, number> = { info: 0, low: 1, medium: 2, high: 3, critical: 4 };

export async function tx<T>(fn: () => T | Promise<T>): Promise<T> {
  return await db.transaction(fn);
}

/**
 * 厂商名归一键：只用于「匹配」，绝不改写展示名。
 *  - 大小写归一：Ctrip / ctrip → ctrip
 *  - 域名形态取品牌段：www.ctrip.com / ctrip.com.cn → ctrip
 *  - 括号尾注不参与：shein（补天上架）→ shein
 *  - 尾巴上的 src 只是「响应中心」标记：小鹏汽车src / 携程-src / OPPOsrc → 小鹏汽车 / 携程 / oppo
 * 注意：MSRC 这类整体缩写归一后是 m，只有库里真存在叫 m 的厂商才会被并过去（目前没有），
 * 没匹配时照旧按原名建新厂商，展示名不受归一影响。
 */
export function normalizeVendorKey(name: string): string {
  let n = name.trim().toLowerCase();
  if (/^[a-z0-9][a-z0-9.-]*\.[a-z]{2,}$/.test(n)) n = n.replace(/^www\./, '').split('.')[0];
  n = n.replace(/[（(][^）)]*[）)]\s*$/, '');
  n = n.replace(/[-_\s]*src$/, '');
  return n.replace(/\s+/g, '');
}

export async function ensureVendor(name: string, note = ''): Promise<number> {
  const n = name.trim();
  if (!n) throw new Error('vendor name required');
  const exist = (await db.prepare('SELECT id FROM vendors WHERE name=?').get(n)) as
    | { id: number }
    | undefined;
  if (exist) return exist.id;
  // 名字不一样不等于不是同一家：先按归一键查显式别名（小鹏汽车 → 小鹏），
  // 再与存量厂商的归一键比对（携程src → 携程），都没有才建新厂商。
  // 没这一步时，同一家公司每个写法都会各建一家（生产实测 ctrip/Ctrip/ctrip.com 三家并存）。
  const key = normalizeVendorKey(n);
  if (key) {
    const alias = (await db
      .prepare('SELECT vendor_id FROM vendor_aliases WHERE alias_key=?')
      .get(key)) as { vendor_id: number } | undefined;
    if (alias) return alias.vendor_id;
    const all = (await db.prepare('SELECT id, name FROM vendors').all()) as Array<{
      id: number;
      name: string;
    }>;
    const matches = all.filter((v) => normalizeVendorKey(v.name) === key);
    if (matches.length > 0) {
      // 多家同键（历史重复）时优先「干净名」——名字本身就是归一键的那家，再按创建先后。
      matches.sort((a, b) => {
        const ac = a.name.trim().toLowerCase() === key ? 0 : 1;
        const bc = b.name.trim().toLowerCase() === key ? 0 : 1;
        return ac - bc || a.id - b.id;
      });
      return matches[0].id;
    }
  }
  const r = await db.prepare('INSERT INTO vendors(name,note) VALUES(?,?)').run(n, note);
  return Number(r.lastInsertRowid);
}

export async function ensureScope(domain: string, vendorId: number | null): Promise<number> {
  const d = scopeDomain(domain);
  if (!d) throw Object.assign(new Error('scope must be a valid domain name'), { statusCode: 400 });
  if (vendorId !== null) await assertEntityExists('vendors', vendorId, 'vendor_id');
  const exist = (await db.prepare('SELECT id FROM scopes WHERE domain=?').get(d)) as
    | { id: number }
    | undefined;
  if (exist) {
    if (vendorId)
      await db
        .prepare('UPDATE scopes SET vendor_id=? WHERE id=? AND vendor_id IS NULL')
        .run(vendorId, exist.id);
    return exist.id;
  }
  const r = await db.prepare('INSERT INTO scopes(domain,vendor_id) VALUES(?,?)').run(d, vendorId);
  return Number(r.lastInsertRowid);
}

/**
 * 资产没显式指定 scope 时，按它自己的根域名找归属 —— 与 ensureScope 只差一点：
 * **归属不明就不登记新的根域名**。
 *
 * 深采(jscrawl)爬 JS 会顺带发现大量外链域名：自家 CDN(alicdn.com)、公共库(jsdelivr.net)、
 * 统计脚本(google-analytics.com)，以及 JS 里被正则误提出来的字符串(localhost / null / injection)。
 * 这些资产推进来时不带 vendor，原先直接走 ensureScope，每碰到一个新域名就建一条 scope。
 * 结果 2026-09-06/07 两天全量深采造出 514 条 vendor_id 为空的「根域名」，
 * 总览那张卡片从 577 涨到 1100，一半是爬虫副产品。
 *
 * 带 vendor 的照旧建：推送方说得清这批资产属于谁，自动登记根域名就是有意义的归类，
 * 不会留下无主记录。归属不明时返回 null，资产照样入库，只是 scope_id 为空 ——
 * 库里本来就有 8 万条这种资产（IP 类算不出根域名），不是异常状态。
 *
 * 已存在的根域名一律照旧关联，所以「先在根域名页建好、再等资产自动归入」这条路不受影响。
 */
export async function resolveAssetScope(
  domain: string,
  vendorId: number | null,
): Promise<number | null> {
  const d = scopeDomain(domain);
  if (!d) return null;
  const exist = (await db.prepare('SELECT id FROM scopes WHERE domain=?').get(d)) as
    | { id: number }
    | undefined;
  if (!exist && vendorId === null) return null;
  // 剩下的两种情况(已存在 / 不存在但归属明确)语义与 ensureScope 完全一致，包括给
  // vendor_id 为空的存量 scope 补上归属，交给它即可。
  return await ensureScope(d, vendorId);
}

export async function upsertTask(t: {
  ext_id?: string | null;
  source: string;
  name: string;
  targets?: string;
  node?: string;
  status?: string;
  progress?: number;
  found?: number;
  raw?: any;
}): Promise<number> {
  const now = new Date().toISOString();
  if (t.ext_id) {
    const exist = (await db
      .prepare('SELECT id,found FROM tasks WHERE source=? AND ext_id=?')
      .get(t.source, t.ext_id)) as { id: number; found: number } | undefined;
    if (exist) {
      const found = t.found === undefined ? exist.found : Math.max(exist.found, t.found);
      await db
        .prepare(
          `UPDATE tasks SET name=?, targets=?, node=?, status=?, progress=?, found=?, raw=?, updated_at=? WHERE id=?`,
        )
        .run(
          t.name,
          t.targets ?? '',
          t.node ?? '',
          t.status ?? 'running',
          t.progress ?? 0,
          found,
          J(t.raw),
          now,
          exist.id,
        );
      return exist.id;
    }
  }
  const r = await db
    .prepare(
      `INSERT INTO tasks(ext_id,source,name,targets,node,status,progress,found,raw,created_at,updated_at)
     VALUES(?,?,?,?,?,?,?,?,?,?,?)`,
    )
    .run(
      t.ext_id ?? null,
      t.source,
      t.name,
      t.targets ?? '',
      t.node ?? '',
      t.status ?? 'queued',
      t.progress ?? 0,
      t.found ?? 0,
      J(t.raw),
      now,
      now,
    );
  return Number(r.lastInsertRowid);
}

function earlier(a: string | null | undefined, b: string | null | undefined): string {
  if (a && b) return a < b ? a : b;
  return a || b || new Date().toISOString();
}

function later(a: string | null | undefined, b: string | null | undefined): string {
  if (a && b) return a > b ? a : b;
  return a || b || new Date().toISOString();
}

export async function upsertAsset(
  a: NormalizedAsset,
  ctx: { vendorId?: number | null; scopeId?: number | null; taskId?: number | null },
) {
  const stableKey=staticResourceKey(a,ctx.vendorId??null,a.source);
  if(stableKey) a={...a,dedup_key:stableKey};
  const now = new Date().toISOString();
  const first = a.first_seen || now;
  const last = a.last_seen || first;
  const exist = await findExistingAsset(a, Boolean(stableKey));
  if (exist) {
    await db
      .prepare(
        `UPDATE assets SET
      type=?, dedup_key=?, host=COALESCE(?,host), domain=COALESCE(?,domain),
      ip=COALESCE(?,ip), port=COALESCE(?,port), protocol=COALESCE(?,protocol),
      url=COALESCE(?,url), title=COALESCE(?,title), status_code=COALESCE(?,status_code),
      body_size=COALESCE(?,body_size), server=COALESCE(?,server), frameworks=?,
      cname=COALESCE(?,cname), cert=COALESCE(?,cert), org=COALESCE(?,org),
      country=COALESCE(?,country), province=COALESCE(?,province), city=COALESCE(?,city),
      asn=COALESCE(?,asn), icp=COALESCE(?,icp), risk=?, tags=?,
      source=?, vendor_id=COALESCE(?, vendor_id), scope_id=COALESCE(?, scope_id),
      task_id=COALESCE(?, task_id), first_seen=?, last_seen=?, extra=?, raw=?
      WHERE id=?`,
      )
      .run(
        a.type,
        a.dedup_key,
        a.host,
        a.domain,
        a.ip,
        a.port,
        a.protocol,
        a.url,
        a.title,
        a.status_code,
        a.body_size,
        a.server,
        J(mergeStringArrays(exist.frameworks, a.frameworks)),
        a.cname,
        J(a.cert),
        a.org,
        a.country,
        a.province,
        a.city,
        a.asn,
        a.icp,
        mergeReviewedRisk(exist.risk, a.risk, exist.extra),
        J(mergeStringArrays(exist.tags, a.tags)),
        a.source,
        ctx.vendorId ?? null,
        ctx.scopeId ?? null,
        ctx.taskId ?? null,
        earlier(exist.first_seen, first),
        later(exist.last_seen, last),
        J(mergeObjects(exist.extra, a.extra), 64 * 1024),
        J(a.raw ?? parseJson(exist.raw), 128 * 1024),
        exist.id,
      );
    await persistAssetIntelligence(exist.id, a, ctx, first, last);
    return { id: exist.id, inserted: false };
  }
  const r = await db
    .prepare(
      `INSERT INTO assets(
      type,dedup_key,host,domain,ip,port,protocol,url,title,status_code,body_size,
      server,frameworks,cname,cert,org,country,province,city,asn,icp,risk,tags,
      source,vendor_id,scope_id,task_id,first_seen,last_seen,extra,raw
    ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
    )
    .run(
      a.type,
      a.dedup_key,
      a.host,
      a.domain,
      a.ip,
      a.port,
      a.protocol,
      a.url,
      a.title,
      a.status_code,
      a.body_size,
      a.server,
      J(a.frameworks),
      a.cname,
      J(a.cert),
      a.org,
      a.country,
      a.province,
      a.city,
      a.asn,
      a.icp,
      a.risk,
      J(a.tags),
      a.source,
      ctx.vendorId ?? null,
      ctx.scopeId ?? null,
      ctx.taskId ?? null,
      first,
      last,
      J(a.extra, 64 * 1024),
      J(a.raw, 128 * 1024),
    );
  const id = Number(r.lastInsertRowid);
  await persistAssetIntelligence(id, a, ctx, first, last);
  return { id, inserted: true };
}

type StoredObservation = {
  id: number;
  content_hash: string;
  title: string | null;
  status_code: number | null;
  body_size: number | null;
  ip: string | null;
  port: number | null;
  protocol: string | null;
  server: string | null;
  risk: string;
  frameworks: string | null;
  cname: string | null;
  cert: string | null;
  tags: string | null;
  metadata: string | null;
  raw: string | null;
};

async function persistAssetIntelligence(
  assetId: number,
  asset: NormalizedAsset,
  ctx: { vendorId?: number | null; scopeId?: number | null; taskId?: number | null },
  firstSeen: string,
  lastSeen: string,
): Promise<void> {
  const source = asset.source.trim().toLowerCase().slice(0, 64) || 'unknown';
  const sourceMetadata = J(
    { vendor_id: ctx.vendorId ?? null, scope_id: ctx.scopeId ?? null },
    8 * 1024,
  );
  await db
    .prepare(
      `
    INSERT INTO asset_sources(asset_id,source,first_seen,last_seen,seen_count,last_task_id,metadata)
    VALUES(?,?,?,?,1,?,?)
    ON CONFLICT(asset_id,source) DO UPDATE SET
      first_seen=CASE WHEN excluded.first_seen < asset_sources.first_seen THEN excluded.first_seen ELSE asset_sources.first_seen END,
      last_seen=CASE WHEN excluded.last_seen > asset_sources.last_seen THEN excluded.last_seen ELSE asset_sources.last_seen END,
      seen_count=asset_sources.seen_count+1,
      last_task_id=COALESCE(excluded.last_task_id,asset_sources.last_task_id),
      metadata=COALESCE(excluded.metadata,asset_sources.metadata)
  `,
    )
    .run(assetId, source, firstSeen, lastSeen, ctx.taskId ?? null, sourceMetadata);

  const snapshot = buildObservationSnapshot(asset);
  const hash = observationHash(snapshot);
  const previousRow = (await db
    .prepare(
      `
    SELECT id,content_hash,title,status_code,body_size,ip,port,protocol,server,risk,
      frameworks,cname,cert,tags,metadata,raw
    FROM asset_observations WHERE asset_id=? AND source=? ORDER BY id DESC LIMIT 1
  `,
    )
    .get(assetId, source)) as StoredObservation | undefined;

  if (!previousRow || previousRow.content_hash !== hash) {
    const inserted = await db
      .prepare(
        `
      INSERT INTO asset_observations(
        asset_id,source,task_id,observed_at,content_hash,title,status_code,body_size,
        ip,port,protocol,server,risk,frameworks,cname,cert,tags,metadata,raw
      ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
    `,
      )
      .run(
        assetId,
        source,
        ctx.taskId ?? null,
        lastSeen,
        hash,
        snapshot.title,
        snapshot.status_code,
        snapshot.body_size,
        snapshot.ip,
        snapshot.port,
        snapshot.protocol,
        snapshot.server,
        snapshot.risk,
        J(snapshot.frameworks, 64 * 1024),
        snapshot.cname,
        J(snapshot.cert, 64 * 1024),
        J(snapshot.tags, 32 * 1024),
        J(snapshot.metadata, 64 * 1024),
        J(snapshot.raw, 128 * 1024),
      );
    const observationId = Number(inserted.lastInsertRowid);
    if (previousRow) {
      const previous = observationFromRow(previousRow);
      const insertChange = db.prepare(`
        INSERT INTO asset_changes(
          asset_id,observation_id,source,field_name,old_value,new_value,detected_at
        ) VALUES(?,?,?,?,?,?,?)
      `);
      for (const change of diffObservations(previous, snapshot)) {
        await insertChange.run(
          assetId,
          observationId,
          source,
          change.field_name,
          toJsonValueText(change.old_value),
          toJsonValueText(change.new_value),
          lastSeen,
        );
      }
    }
  }

  const intelligence = extractIntelligence(asset);
  const upsertPathSQL = `
    INSERT INTO asset_paths(
      asset_id,source,url,path,query_string,status_code,title,body_size,risk,
      first_seen,last_seen,seen_count,metadata
    ) VALUES(?,?,?,?,?,?,?,?,?,?,?,1,?)
    ON CONFLICT(asset_id,source,url_hash) DO UPDATE SET
      path=excluded.path,
      query_string=excluded.query_string,
      status_code=COALESCE(excluded.status_code,asset_paths.status_code),
      title=COALESCE(excluded.title,asset_paths.title),
      body_size=COALESCE(excluded.body_size,asset_paths.body_size),
      risk=CASE
        WHEN CASE excluded.risk WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END
           >= CASE asset_paths.risk WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END
        THEN excluded.risk ELSE asset_paths.risk END,
      first_seen=CASE WHEN excluded.first_seen < asset_paths.first_seen THEN excluded.first_seen ELSE asset_paths.first_seen END,
      last_seen=CASE WHEN excluded.last_seen > asset_paths.last_seen THEN excluded.last_seen ELSE asset_paths.last_seen END,
      seen_count=asset_paths.seen_count+1,
      metadata=COALESCE(excluded.metadata,asset_paths.metadata)
  `;
  const upsertPathRows: unknown[][]=[];
  for (const path of intelligence.paths.slice(0, 500)) {
    upsertPathRows.push([
      assetId,
      source,
      path.url,
      path.path,
      path.query_string,
      path.status_code,
      path.title,
      path.body_size,
      path.risk,
      firstSeen,
      lastSeen,
      J(path.metadata, 8 * 1024),
    ]);
  }
  await executeIntelligenceRows(upsertPathSQL, upsertPathRows, row=>String(row[2]));

  const upsertExternalSQL = `
    INSERT INTO external_urls(
      asset_id,source,url,host,relation,first_seen,last_seen,seen_count,metadata
    ) VALUES(?,?,?,?,?,?,?,1,?)
    ON CONFLICT(asset_id,source,url_hash) DO UPDATE SET
      host=excluded.host,
      relation=excluded.relation,
      first_seen=CASE WHEN excluded.first_seen < external_urls.first_seen THEN excluded.first_seen ELSE external_urls.first_seen END,
      last_seen=CASE WHEN excluded.last_seen > external_urls.last_seen THEN excluded.last_seen ELSE external_urls.last_seen END,
      seen_count=external_urls.seen_count+1,
      metadata=COALESCE(excluded.metadata,external_urls.metadata)
  `;
  const upsertExternalRows: unknown[][]=[];
  for (const external of intelligence.externalUrls.slice(0, 500)) {
    upsertExternalRows.push([
      assetId,
      source,
      external.url,
      external.host,
      external.relation,
      firstSeen,
      lastSeen,
      J(external.metadata, 8 * 1024),
    ]);
  }
  await executeIntelligenceRows(upsertExternalSQL, upsertExternalRows, row=>String(row[2]));

  const upsertFactSQL = `
    INSERT INTO asset_facts(
      asset_id,source,category,fact_key,fact_value,metadata,first_seen,last_seen,seen_count
    ) VALUES(?,?,?,?,?,?,?,?,1)
    ON CONFLICT(asset_id,source,category,fact_key,(md5(fact_value))) DO UPDATE SET
      metadata=COALESCE(excluded.metadata,asset_facts.metadata),
      first_seen=CASE WHEN excluded.first_seen < asset_facts.first_seen THEN excluded.first_seen ELSE asset_facts.first_seen END,
      last_seen=CASE WHEN excluded.last_seen > asset_facts.last_seen THEN excluded.last_seen ELSE asset_facts.last_seen END,
      seen_count=asset_facts.seen_count+1
  `;
  const upsertFactRows: unknown[][]=[];
  for (const fact of intelligence.facts.slice(0, 256)) {
    upsertFactRows.push([
      assetId,
      source,
      fact.category,
      fact.fact_key,
      fact.fact_value,
      J(fact.metadata, 8 * 1024),
      firstSeen,
      lastSeen,
    ]);
  }
  await executeIntelligenceRows(upsertFactSQL, upsertFactRows, row=>String(JSON.stringify([row[2],row[3],row[4]])));

  const upsertJavascript = db.prepare(`
    INSERT INTO asset_javascript(
      asset_id,source,url,host,file_name,kind,is_key,key_score,reasons,size,
      content_hash,sourcemap_url,endpoint_count,metadata,first_seen,last_seen,seen_count,noise_reason,quality_base
    ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,1,?,?)
    ON CONFLICT(asset_id,source,url_hash) DO UPDATE SET
      host=excluded.host,
      file_name=excluded.file_name,
      kind=CASE WHEN excluded.kind<>'unknown' THEN excluded.kind ELSE asset_javascript.kind END,
      is_key=CASE WHEN excluded.noise_reason<>'' THEN 0 ELSE GREATEST(asset_javascript.is_key,excluded.is_key) END,
      key_score=CASE WHEN excluded.noise_reason<>'' THEN 0 ELSE GREATEST(asset_javascript.key_score,excluded.key_score) END,
      reasons=CASE WHEN excluded.key_score>=asset_javascript.key_score THEN excluded.reasons ELSE asset_javascript.reasons END,
      size=COALESCE(excluded.size,asset_javascript.size),
      content_hash=COALESCE(excluded.content_hash,asset_javascript.content_hash),
      sourcemap_url=COALESCE(excluded.sourcemap_url,asset_javascript.sourcemap_url),
      endpoint_count=CASE
        WHEN excluded.endpoint_count IS NULL THEN asset_javascript.endpoint_count
        WHEN asset_javascript.endpoint_count IS NULL THEN excluded.endpoint_count
        ELSE GREATEST(asset_javascript.endpoint_count,excluded.endpoint_count) END,
      metadata=COALESCE(excluded.metadata,asset_javascript.metadata),
      noise_reason=CASE WHEN excluded.noise_reason<>'' THEN excluded.noise_reason
        WHEN asset_javascript.noise_reason='duplicate_content' AND asset_javascript.content_hash IS NOT DISTINCT FROM excluded.content_hash THEN 'duplicate_content' ELSE '' END,
      quality_base=excluded.quality_base,
      first_seen=CASE WHEN excluded.first_seen<asset_javascript.first_seen THEN excluded.first_seen ELSE asset_javascript.first_seen END,
      last_seen=CASE WHEN excluded.last_seen>asset_javascript.last_seen THEN excluded.last_seen ELSE asset_javascript.last_seen END,
      seen_count=asset_javascript.seen_count+1
    RETURNING id
  `);
  const insertJavascriptVersion = db.prepare(`
    INSERT OR IGNORE INTO asset_javascript_versions(
      javascript_id,content_hash,size,observed_at,metadata
    ) VALUES(?,?,?,?,?)
  `);
  for (const script of intelligence.javascript.slice(0, 500)) {
    const current = (await upsertJavascript.get(
      assetId,
      source,
      script.url,
      script.host,
      script.file_name,
      script.kind,
      script.is_key ? 1 : 0,
      script.key_score,
      J(script.reasons, 8 * 1024),
      script.size,
      script.content_hash,
      script.sourcemap_url,
      script.endpoint_count,
      J(script.metadata, 16 * 1024),
      firstSeen,
      lastSeen,
      script.noise_reason||'',
      JSON.stringify({is_key:script.is_key,key_score:script.key_score,reasons:script.reasons}),
    )) as { id: number };
    await enqueueJavascriptQuality(current.id);
    if (!script.content_hash) continue;
    await insertJavascriptVersion.run(
      current.id,
      script.content_hash,
      script.size,
      lastSeen,
      J(
        {
          key_score: script.key_score,
          reasons: script.reasons,
          sourcemap_url: script.sourcemap_url,
          endpoint_count: script.endpoint_count,
          ...script.metadata,
        },
        16 * 1024,
      ),
    );
  }
}

function observationFromRow(row: StoredObservation): ObservationSnapshot {
  return {
    title: row.title,
    status_code: row.status_code,
    body_size: row.body_size,
    ip: row.ip,
    port: row.port,
    protocol: row.protocol,
    server: row.server,
    risk: row.risk,
    frameworks: jsonStringArray(row.frameworks),
    cname: row.cname,
    cert: parseJson(row.cert),
    tags: jsonStringArray(row.tags),
    metadata: parseJson(row.metadata),
    raw: parseJson(row.raw),
  };
}

function jsonStringArray(value: unknown): string[] | null {
  const parsed = parseJson(value);
  return Array.isArray(parsed) ? parsed.map(String) : null;
}

export async function assetCount(where = '1=1', params: any[] = []) {
  return ((await db.prepare(`SELECT COUNT(*) c FROM assets WHERE ${where}`).get(...params)) as any)
    .c as number;
}

export { num };

type ExistingAsset = {
  id: number;
  first_seen: string;
  last_seen: string;
  frameworks: string | null;
  tags: string | null;
  extra: string | null;
  raw: string | null;
  risk: string;
};

async function findExistingAsset(a: NormalizedAsset, strictContentKey=false): Promise<ExistingAsset | undefined> {
  const columns = 'id,first_seen,last_seen,frameworks,tags,extra,raw,risk';
  const keys = [
    ...new Set(
      [a.dedup_key, ...(strictContentKey?[]:[a.legacy_dedup_key])].filter(
        (key): key is string => typeof key === 'string' && key.length > 0,
      ),
    ),
  ];
  const byKey = (await db
    .prepare(
      `SELECT ${columns} FROM assets WHERE type=? AND dedup_key IN (${keys.map(() => '?').join(',')}) LIMIT 1`,
    )
    .get(a.type, ...keys)) as ExistingAsset | undefined;
  if (byKey) return byKey;
  if (strictContentKey) return undefined;
  if (['app','miniapp','wechat'].includes(a.type)) return undefined;

  if (a.url) {
    const byUrl = (await db
      .prepare(
        `SELECT ${columns} FROM assets WHERE type=? AND md5(rtrim(url, '/'))=md5(rtrim(?, '/'))
         AND rtrim(url, '/')=rtrim(?, '/') ORDER BY id LIMIT 1`,
      )
      .get(a.type, a.url, a.url)) as ExistingAsset | undefined;
    if (byUrl) return byUrl;
    return undefined;
  }
  if (a.port && (a.ip || a.host)) {
    return (await db
      .prepare(
        `SELECT ${columns} FROM assets
       WHERE type=? AND port=? AND protocol IS ? AND (ip=? OR host=?) ORDER BY id LIMIT 1`,
      )
      .get(a.type, a.port, a.protocol, a.ip, a.host)) as ExistingAsset | undefined;
  }
  if (a.ip) {
    return (await db
      .prepare(`SELECT ${columns} FROM assets WHERE type=? AND ip=? ORDER BY id LIMIT 1`)
      .get(a.type, a.ip)) as ExistingAsset | undefined;
  }
  if (a.host) {
    return (await db
      .prepare(`SELECT ${columns} FROM assets WHERE type=? AND host=? ORDER BY id LIMIT 1`)
      .get(a.type, a.host)) as ExistingAsset | undefined;
  }
  return undefined;
}

function parseJson(value: unknown): any {
  if (typeof value !== 'string') return value;
  try {
    return JSON.parse(value);
  } catch {
    return null;
  }
}

function mergeStringArrays(oldValue: unknown, newValue: unknown): string[] | null {
  const oldItems = parseJson(oldValue);
  const newItems = parseJson(newValue);
  const merged = [
    ...(Array.isArray(oldItems) ? oldItems : []),
    ...(Array.isArray(newItems) ? newItems : []),
  ]
    .map(String)
    .map((x) => x.trim())
    .filter(Boolean);
  return merged.length ? [...new Set(merged)] : null;
}

function mergeObjects(oldValue: unknown, newValue: unknown): Record<string, any> | null {
  const oldObject = parseJson(oldValue);
  const newObject = parseJson(newValue);
  const merged = {
    ...(oldObject && typeof oldObject === 'object' && !Array.isArray(oldObject) ? oldObject : {}),
    ...(newObject && typeof newObject === 'object' && !Array.isArray(newObject) ? newObject : {}),
  };
  if (oldObject?.risk_review?.kind === 'manual') merged.risk_review = oldObject.risk_review;
  return Object.keys(merged).length ? merged : null;
}

function higherRisk(oldRisk: string, newRisk: string): string {
  return (RISK_WEIGHT[newRisk] ?? 0) >= (RISK_WEIGHT[oldRisk] ?? 0) ? newRisk : oldRisk;
}

const ENTITY_TABLES = new Set(['vendors', 'scopes', 'tasks']);

export async function assertEntityExists(
  table: 'vendors' | 'scopes' | 'tasks',
  id: number,
  field = 'id',
): Promise<void> {
  if (!ENTITY_TABLES.has(table) || !Number.isInteger(id) || id <= 0) {
    throw Object.assign(new Error(`${field} invalid`), { statusCode: 400 });
  }
  const row = await db.prepare(`SELECT id FROM ${table} WHERE id=?`).get(id);
  if (!row) throw Object.assign(new Error(`${field} not found`), { statusCode: 400 });
}

/** 根域名已绑定的厂商，没绑返回 null。 */
export async function getScopeVendorId(scopeId: number): Promise<number | null> {
  const row = (await db.prepare('SELECT vendor_id FROM scopes WHERE id=?').get(scopeId)) as
    | { vendor_id: number | null }
    | undefined;
  return row?.vendor_id ?? null;
}

export async function assertScopeMatchesVendor(
  scopeId: number | null,
  vendorId: number | null,
): Promise<void> {
  if (scopeId === null || vendorId === null) return;
  const scope = (await db.prepare('SELECT vendor_id FROM scopes WHERE id=?').get(scopeId)) as
    | { vendor_id: number | null }
    | undefined;
  if (!scope) throw Object.assign(new Error('scope_id not found'), { statusCode: 400 });
  if (scope.vendor_id !== null && scope.vendor_id !== vendorId) {
    throw Object.assign(new Error('scope_id does not belong to vendor_id'), { statusCode: 400 });
  }
}
