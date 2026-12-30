import type { FastifyInstance, FastifyRequest } from 'fastify';
import { z } from 'zod';
import { hasAiScope, requireAiScopes, requireAiToken, type AiScope } from '../auth';
import { db } from '../db';
import { ASSET_SORTABLE, assetFilters } from '../lib/assetsQuery';
import { cached } from '../lib/queryCache';
import { allowedVendorIds, canSeeVendor, vendorScopeFor, vendorScopeSql } from '../lib/vendorScope';
import { isMainThread } from 'node:worker_threads';
import { aiProxyRoutes } from '../lib/libraryWorkers';
import { mobileTimeOwnershipFilters, OWNERSHIP } from './mobileAssets';
import { registerAiReadViews } from './aiReadViews';
import { overviewAggregates, scopedAggregates } from '../lib/overviewSnapshot';
import {cursorContext,decodeAssetCursor,encodeAssetCursor,cursorBranches} from '../lib/assetCursor';
import {AI_RATE_LIMIT} from '../lib/aiRateLimit';

const positiveId = z.coerce.number().int().safe().positive();
const BooleanQuery = z
  .enum(['1', '0', 'true', 'false'])
  .transform((value) => value === '1' || value === 'true');
const PageFields = {
  page: z.coerce.number().int().min(1).max(1_000_000).default(1),
  size: z.coerce.number().int().min(1).max(200).default(50),
  include_total: BooleanQuery.default('true'),
};
const AssetQuery = z
  .object({
    ...PageFields,
    q: z.string().trim().max(2048).optional(),
    source: z.string().trim().max(64).optional(),
    ownership: z.enum(['all','verified','matched','pending','confirmed','rejected']).default('all'),
    new_since: z.enum(['all','today','week','watch']).default('all'),
    type: z
      .enum([
        'web',
        'domain',
        'subdomain',
        'ip',
        'port',
        'service',
        'cert',
        'company',
        'email',
        'leak',
        'other',
        'app',
        'miniapp',
        'wechat',
      ])
      .optional(),
    risk: z.enum(['critical', 'high', 'medium', 'low', 'info']).optional(),
    risks: z.string().max(256).optional(),
    vendor_id: positiveId.optional(),
    scope_id: positiveId.optional(),
    task_id: positiveId.optional(),
    status: z.coerce.number().int().min(100).max(599).optional(),
    sort: z
      .enum(['last_seen', 'first_seen', 'status_code', 'port', 'host', 'risk','id'])
      .default('last_seen'),
    dir: z.enum(['asc', 'desc', 'ASC', 'DESC']).default('desc'),
    updated_after: z.string().trim().datetime({ offset: true }).optional(),
    include_raw: BooleanQuery.default('false'),
    cursor:z.string().min(1).max(8192).optional(),
  })
  .strict();
const DetailQuery = z
  .object({
    include_raw: BooleanQuery.default('false'),
  })
  .strict();
const MetadataListQuery = z
  .object({
    ...PageFields,
    q: z.string().trim().max(512).optional(),
  })
  .strict();
const ScopeListQuery = MetadataListQuery.extend({
  vendor_id: positiveId.optional(),
}).strict();
const TaskListQuery = MetadataListQuery.extend({
  status: z.enum(['queued', 'running', 'done', 'failed']).optional(),
  source: z.string().trim().max(64).optional(),
  include_raw: BooleanQuery.default('false'),
}).strict();
const IntelligenceListQuery = z
  .object({
    ...PageFields,
    q: z.string().trim().max(1024).optional(),
    host: z.string().trim().max(253).optional(),
    source: z.string().trim().max(64).optional(),
    asset_id: positiveId.optional(),
    updated_after: z.string().trim().datetime({ offset: true }).optional(),
    include_raw: BooleanQuery.default('false'),
  })
  .strict();
const JavascriptQuery = IntelligenceListQuery.extend({
  key_only: BooleanQuery.default('true'),
  include_noise: BooleanQuery.default('false'),
}).strict();
const ChangeQuery = z
  .object({
    ...PageFields,
    asset_id: positiveId.optional(),
    field: z.string().trim().max(64).optional(),
    updated_after: z.string().trim().datetime({ offset: true }).optional(),
  })
  .strict();

const SAFE_ASSET_COLUMNS = `a.id,a.type,a.host,a.domain,a.ip,a.port,a.protocol,a.url,a.title,
  a.status_code,a.body_size,a.server,a.frameworks,a.cname,a.cert,a.org,a.country,a.province,
  a.city,a.asn,a.icp,a.risk,a.tags,a.source,a.vendor_id,a.scope_id,a.task_id,a.first_seen,
  a.last_seen`;

function aiOptions(...scopes: AiScope[]) {
  return {
    preHandler: [requireAiToken, requireAiScopes(...scopes)],
    config: { rateLimit: AI_RATE_LIMIT },
  };
}

function parseJson(value: unknown): unknown {
  if (typeof value !== 'string') return value;
  try {
    return JSON.parse(value);
  } catch {
    return value;
  }
}

function decorateAsset(row: Record<string, any>) {
  for (const key of ['frameworks', 'tags', 'cert', 'extra', 'raw']) {
    if (key in row) row[key] = parseJson(row[key]);
  }
  return row;
}

function decorateTask(row: Record<string, any>) {
  if ('raw' in row) row.raw = parseJson(row.raw);
  return row;
}

function escapeLike(value: string): string {
  return value.replace(/[\\%_]/g, '\\$&');
}

function ensureRawAccess(req: FastifyRequest, includeRaw: boolean): void {
  if (includeRaw && !hasAiScope(req, 'assets:raw')) {
    throw Object.assign(new Error('assets:raw scope required'), { statusCode: 403 });
  }
}

function pageResult(items: unknown[], total: number | null, page: number, size: number) {
  return {
    items: items.slice(0, size),
    total: total === null ? null : Number(total),
    total_exact: total !== null,
    page,
    size,
    has_more: total === null ? items.length > size : page * size < Number(total),
  };
}

/**
 * 受限账号（试用会员的 SRC 配额）的总览，与 routes/stats.ts 的 computeScopedOverview 同口径：
 * 从网页共用的后台快照中按 SRC 聚合，去掉 sources / tasks / recent_tasks。
 * AI Token 走的是同一个 req.user，不单独放行。
 */
async function scopedOverview(ids: number[]) {
  const base = {
    assets: 0,
    vendors: 0,
    scopes: 0,
    scopes_unowned: 0,
    tasks: 0,
    high_risk: 0,
    risk: {} as Record<string, number>,
    by_type: [] as any[],
    sources: [] as any[],
    recent_tasks: [] as any[],
    scoped: true,
    updated_at: new Date().toISOString(),
  };
  if (!ids.length) return base;
  const ph = ids.map(() => '?').join(',');
  const one = async (sql: string) => (await db.prepare(sql).get(...ids)) as any;
  const data = scopedAggregates(await overviewAggregates(), ids);
  const riskMap = data.riskMap;
  return {
    ...base,
    assets: data.total,
    vendors: ids.length,
    scopes: Number(
      (await one(`SELECT COUNT(*) AS count FROM scopes WHERE vendor_id IN (${ph})`)).count,
    ),
    high_risk: (riskMap.critical || 0) + (riskMap.high || 0),
    risk: riskMap,
    by_type: data.byType.map(row => ({type:row.type,count:row.c})),
  };
}

async function overview() {
  const one = async (sql: string, ...params: any[]) =>
    (await db.prepare(sql).get(...params)) as any;
  const all = async (sql: string, ...params: any[]) =>
    (await db.prepare(sql).all(...params)) as any[];
  // Use the same atomic background snapshot as the website. Every cold MCP
  // worker must not rescan millions of assets and source rows independently.
  const data = await overviewAggregates();
  const riskMap = Object.fromEntries(data.risk.map(row => [row.risk,row.c]));
  return {
    assets: data.total,
    vendors: Number((await one('SELECT COUNT(*) AS count FROM vendors')).count),
    // 与 routes/stats.ts 同口径：scopes 只数有厂商归属的，未归属的单独给
    scopes: Number(
      (await one('SELECT COUNT(*) AS count FROM scopes WHERE vendor_id IS NOT NULL')).count,
    ),
    scopes_unowned: Number(
      (await one('SELECT COUNT(*) AS count FROM scopes WHERE vendor_id IS NULL')).count,
    ),
    tasks: Number((await one('SELECT COUNT(*) AS count FROM tasks')).count),
    high_risk: (riskMap.critical || 0) + (riskMap.high || 0),
    risk: riskMap,
    by_type: data.byType.map(row => ({type:row.type,count:row.c})),
    sources: data.sources.map(row => ({source:row.source,count:row.c})),
    recent_tasks: await all(`SELECT id,name,source,node,status,progress,found,targets,updated_at
      FROM tasks ORDER BY updated_at DESC LIMIT 10`),
    updated_at: new Date().toISOString(),
  };
}

// 分页 total 与翻到第几页无关，但每页都要重算一次。AI 接口的查询词往往是几十个 OR 拼起来的
// 长搜索(实测单条 8~24s)，而 node:sqlite 同步阻塞会把这段时间里的所有前端请求一起冻住 ——
// 界面上的"点一下没反应"很多就是在等这类查询。按过滤条件缓存后，同一组条件只算第一次。
const AI_TOTAL_TTL_MS = 30_000;

export default async function aiRoutes(app: FastifyInstance) {
  if (isMainThread) return await aiProxyRoutes(app);
  await registerAiReadViews(app);
  app.get(
    '/api/ai/v1/me',
    {
      preHandler: requireAiToken,
      config: { rateLimit: AI_RATE_LIMIT },
    },
    async (req) => {
      const user = (req as any).user;
      const principal = (req as any).aiPrincipal;
      const granted = new Set<AiScope>(principal.scopes);
      const endpoints = [
        { path: '/api/ai/v1/assets', scope: 'assets:read' },
        { path: '/api/ai/v1/assets/{id}', scope: 'assets:read' },
        { path: '/api/ai/v1/overview', scope: 'metadata:read' },
        { path: '/api/ai/v1/vendors', scope: 'metadata:read' },
        { path: '/api/ai/v1/scopes', scope: 'metadata:read' },
        { path: '/api/ai/v1/tasks', scope: 'metadata:read' },
        { path: '/api/ai/v1/paths', scope: 'intelligence:read' },
        { path: '/api/ai/v1/javascript', scope: 'intelligence:read' },
        { path: '/api/ai/v1/changes', scope: 'intelligence:read' },
      { path: '/api/ai/v1/mobile-assets', scope: 'assets:read' },
      { path: '/api/ai/v1/library', scope: 'assets:read' },
      { path: '/api/ai/v1/library/stats', scope: 'assets:read' },
      { path: '/api/ai/v1/library/{host}', scope: 'intelligence:read' },
      { path: '/api/ai/v1/rule-matches', scope: 'intelligence:read' },
      { path: '/api/ai/v1/relations', scope: 'intelligence:read' },
      { path: '/api/ai/v1/facts', scope: 'intelligence:read' },
      ].filter((item) => granted.has(item.scope as AiScope));
      return {
        api_version: 'v1',
        read_only: true,
        user: { id: user.uid, username: user.username, role: user.role },
        token: {
          id: principal.token_id,
          name: principal.token_name,
          scopes: principal.scopes,
          expires_at: principal.expires_at,
        },
        endpoints,
      };
    },
  );

  app.get('/api/ai/v1/overview', aiOptions('metadata:read'), async (req) => {
    const ids = await allowedVendorIds(req);
    return ids === null
      ? await cached('ai:overview', 60_000, overview)
      : await cached(`ai:overview:${ids.join(',')}`, 60_000, async () => await scopedOverview(ids));
  });

  app.get('/api/ai/v1/assets', aiOptions('assets:read'), async (req) => {
    const query = AssetQuery.parse(req.query || {});
    ensureRawAccess(req, query.include_raw);
    const mobile = ['app','miniapp','wechat'].includes(query.type || '');
    if(!mobile && (query.ownership !== 'all' || query.new_since !== 'all'))
      throw Object.assign(new Error('ownership/new_since require a mobile type'), {statusCode:400});
    const ids=await allowedVendorIds(req);
    const filtered = assetFilters(query, vendorScopeSql(ids));
    const conditions = [filtered.whereSql];
    const params = [...filtered.params];
    if (query.updated_after) {
      conditions.push('datetime(a.last_seen)>=datetime(?)');
      params.push(query.updated_after);
    }
    if(mobile) {
      const mobileFilters=await mobileTimeOwnershipFilters(query);
      conditions.push(...mobileFilters.conditions);params.push(...mobileFilters.params);
    }
    const where = conditions.join(' AND ');
    const sort = query.sort==='id'?'a.id':ASSET_SORTABLE[query.sort];
    const direction = query.dir.toLowerCase() === 'asc' ? 'ASC' : 'DESC';
    const nulls=query.sort==='id'?(direction==='ASC'?'LAST':'FIRST'):(direction==='ASC'?'FIRST':'LAST');
    const idNulls=query.sort==='id'?nulls:(direction==='ASC'?'FIRST':'LAST');
    const order=`${sort} ${direction} NULLS ${nulls},a.id ${direction} NULLS ${idNulls}`;
    const context=cursorContext([(req as any).user.uid,(req as any).aiPrincipal.token_id,ids===null?null:[...ids].sort((a,b)=>a-b),where,params,query.sort,direction,query.size,query.include_raw]);
    const cursor=query.cursor?decodeAssetCursor(query.cursor,context):undefined;
    if(cursor&&query.page!==1)throw Object.assign(new Error('cursor 与 page 不能同时使用'),{statusCode:400});
    const page=cursor?.page??query.page;
    // Capture an upper ID once for a stable export; preserve it across pages.
    const ceiling=cursor?.ceiling??(query.sort==='id'?Number((await db.prepare(`SELECT max(a.id) id FROM assets_visible a WHERE ${where}`).get(...params)).id||0):undefined);
    const countWhere=ceiling===undefined?where:`${where} AND a.id<=?`;
    const countParams=ceiling===undefined?params:[...params,ceiling];
    const total = query.include_total ? await cached(
      `ai:total:assets:${countWhere}|${JSON.stringify(countParams)}`,
      AI_TOTAL_TTL_MS,
      async () =>
        (
          (await db
            .prepare(`SELECT COUNT(*) AS count FROM assets_visible a WHERE ${countWhere}`)
            .get(...countParams)) as { count: number }
        ).count,
    ): null;
    const extraColumns = (query.include_raw ? ',a.extra,a.raw' : '') + (mobile ? `,${OWNERSHIP} AS ownership_status` : '');
    // ID ordering gives a stable full export while last_seen continues changing.
    const limit=query.size+1,selectParams:any[]=[];
    const branches=cursor?cursorBranches(sort,direction,cursor.value,cursor.id):[{sql:'1=1',params:[]}];
    const ceilingSql=ceiling===undefined?'':' AND a.id<=?';
    const selected=branches.map(branch=>{
      selectParams.push(...params,...branch.params,...(ceiling===undefined?[]:[ceiling]),limit);
      if(!cursor)selectParams.push((query.page-1)*query.size);
      return `(SELECT a.id,${sort} AS position FROM assets_visible a WHERE ${where} AND (${branch.sql})${ceilingSql}
        ORDER BY ${order} LIMIT ?${cursor?'':' OFFSET ?'})`;
    }).join(' UNION ALL ');
    const items = (
      (await db
        .prepare(
          `WITH selected AS MATERIALIZED (SELECT * FROM (${selected}) candidates ORDER BY position ${direction} NULLS ${nulls},id ${direction} NULLS ${idNulls} LIMIT ${limit})
      SELECT ${SAFE_ASSET_COLUMNS}${extraColumns},
        v.name AS vendor_name,s.domain AS scope_domain,page.position AS _cursor_value
      FROM selected page JOIN assets_visible a ON a.id=page.id
      LEFT JOIN vendors v ON v.id=a.vendor_id
      LEFT JOIN scopes s ON s.id=a.scope_id
      ORDER BY page.position ${direction} NULLS ${nulls},a.id ${direction} NULLS ${idNulls}`,
        )
        .all(...selectParams)) as Array<Record<string, any>>
    ).map(decorateAsset);
    const hasMore=items.length>query.size,last=items[Math.min(items.length,query.size)-1];
    const next=hasMore&&last?encodeAssetCursor({v:1,context,value:last._cursor_value,id:last.id,page:page+1,
      expires:cursor?.expires??Date.now()+86400000,...(ceiling===undefined?{}:{ceiling})}):null;
    for(const row of items)delete row._cursor_value;
    return {...pageResult(items,total,page,query.size),has_more:hasMore,next_cursor:next};
  });

  app.get('/api/ai/v1/assets/:id', aiOptions('assets:read'), async (req, reply) => {
    const id = positiveId.parse((req.params as any).id);
    const query = DetailQuery.parse(req.query || {});
    ensureRawAccess(req, query.include_raw);
    const extraColumns = query.include_raw ? ',a.extra,a.raw' : '';
    const row = (await db
      .prepare(
        `SELECT ${SAFE_ASSET_COLUMNS}${extraColumns},
        v.name AS vendor_name,s.domain AS scope_domain
      FROM assets_visible a
      LEFT JOIN vendors v ON v.id=a.vendor_id
      LEFT JOIN scopes s ON s.id=a.scope_id
      WHERE a.id=?`,
      )
      .get(id)) as Record<string, any> | undefined;
    if (!row) return reply.code(404).send({ error: 'not found' });
    // 与 /api/assets/:id 一致：不可见的资产按 404 处理，不用 403（否则能靠遍历 id 数出别家规模）。
    const scopeIds = await allowedVendorIds(req);
    if (!canSeeVendor(scopeIds, row.vendor_id)) return reply.code(404).send({ error: 'not found' });

    const sources = (await db
      .prepare(
        `SELECT source,first_seen,last_seen,seen_count,last_task_id
      FROM asset_sources WHERE asset_id=? ORDER BY last_seen DESC`,
      )
      .all(id)) as Array<Record<string, any>>;
    const relatedConditions: string[] = [];
    const relatedParams: Array<string | number> = [id];
    for (const field of ['host', 'domain', 'ip'] as const) {
      if (row[field]) {
        relatedConditions.push(`${field}=?`);
        relatedParams.push(row[field]);
      }
    }
    // 同 host / 同 domain / 同 IP 会跨到别家厂商，这一跳要单独挡。
    const relatedScope = vendorScopeSql(scopeIds, '');
    const related = relatedConditions.length
      ? await db
          .prepare(
            `SELECT id,type,host,domain,ip,port,protocol,url,title,status_code,risk,source,last_seen
          FROM assets_visible WHERE id<>? AND (${relatedConditions.join(' OR ')}) AND ${relatedScope.sql}
          ORDER BY last_seen DESC LIMIT 80`,
          )
          .all(...relatedParams, ...relatedScope.params)
      : [];

    const response: Record<string, unknown> = {
      asset: decorateAsset(row),
      sources,
      related,
    };
    if (hasAiScope(req, 'intelligence:read')) {
      const metadataColumn = query.include_raw ? ',metadata' : '';
      const pathRows = (await db
        .prepare(
          `SELECT id,source,url,path,query_string,status_code,title,body_size,
          risk,first_seen,last_seen,seen_count${metadataColumn}
        FROM asset_paths WHERE asset_id=? ORDER BY last_seen DESC,id DESC LIMIT 500`,
        )
        .all(id)) as unknown as Array<Record<string, any>>;
      const paths = pathRows.map((item) => {
        if ('metadata' in item) item.metadata = parseJson(item.metadata);
        return item;
      });
      const javascriptRows = (await db
        .prepare(
          `SELECT id,source,url,host,file_name,kind,is_key,key_score,
          reasons,size,content_hash,sourcemap_url,endpoint_count,first_seen,last_seen,seen_count${metadataColumn}
        FROM asset_javascript WHERE asset_id=?
        ORDER BY is_key DESC,key_score DESC,last_seen DESC,id DESC LIMIT 300`,
        )
        .all(id)) as unknown as Array<Record<string, any>>;
      const javascript = javascriptRows.map((item) => ({
        ...item,
        is_key: Boolean(item.is_key),
        reasons: parseJson(item.reasons) || [],
        ...('metadata' in item ? { metadata: parseJson(item.metadata) } : {}),
      }));
      const factRows = (await db
        .prepare(
          `SELECT id,source,category,fact_key,fact_value,first_seen,last_seen,
          seen_count${metadataColumn}
        FROM asset_facts WHERE asset_id=? ORDER BY last_seen DESC,id DESC LIMIT 1000`,
        )
        .all(id)) as unknown as Array<Record<string, any>>;
      const facts = factRows.map((item) => ({
        ...item,
        fact_value: parseJson(item.fact_value),
        ...('metadata' in item ? { metadata: parseJson(item.metadata) } : {}),
      }));
      const changeRows = (await db
        .prepare(
          `SELECT id,observation_id,source,field_name,old_value,new_value,detected_at
        FROM asset_changes WHERE asset_id=? ORDER BY detected_at DESC,id DESC LIMIT 300`,
        )
        .all(id)) as unknown as Array<Record<string, any>>;
      const changes = changeRows.map((item) => ({
        ...item,
        old_value: parseJson(item.old_value),
        new_value: parseJson(item.new_value),
      }));
      response.intelligence = { paths, javascript, facts, changes };
    }
    return response;
  });

  app.get('/api/ai/v1/vendors', aiOptions('metadata:read'), async (req) => {
    const query = MetadataListQuery.parse(req.query || {});
    const params: Array<string | number> = [];
    const conditions: string[] = [];
    if (query.q) {
      conditions.push("v.name LIKE ? ESCAPE '\\'");
      params.push(`%${escapeLike(query.q)}%`);
    }
    const vendorIds = await allowedVendorIds(req);
    if (vendorIds !== null) {
      conditions.push(vendorIds.length ? `v.id IN (${vendorIds.map(() => '?').join(',')})` : '0=1');
      params.push(...vendorIds);
    }
    const where = conditions.length ? `WHERE ${conditions.join(' AND ')}` : '';
    const total = await cached(
      `ai:total:vendors:${where}|${JSON.stringify(params)}`,
      AI_TOTAL_TTL_MS,
      async () =>
        (
          (await db.prepare(`SELECT COUNT(*) AS count FROM vendors v ${where}`).get(...params)) as {
            count: number;
          }
        ).count,
    );
    const rows = (await db
      .prepare(
        `SELECT v.id,v.name,v.note,v.created_at
      FROM vendors v ${where} ORDER BY v.id DESC LIMIT ? OFFSET ?`,
      )
      .all(...params, query.size, (query.page - 1) * query.size)) as Array<{
      id: number;
      name: string;
      note: string;
      created_at: string;
    }>;
    const rowIds = rows.map((v) => v.id);
    const overview = rowIds.length ? await overviewAggregates() : null;
    const scopeCounts = new Map<number, number>();
    if (rowIds.length) {
      const ph = rowIds.map(() => '?').join(',');
      const sRows = (await db
        .prepare(`SELECT vendor_id, COUNT(*) AS c FROM scopes WHERE vendor_id IN (${ph}) GROUP BY vendor_id`)
        .all(...rowIds)) as Array<{ vendor_id: number; c: number }>;
      for (const r of sRows) scopeCounts.set(Number(r.vendor_id), Number(r.c));
    }
    const items = rows.map((v) => ({
      ...v,
      assets: overview?.vendors[String(v.id)]?.total ?? 0,
      scopes: scopeCounts.get(Number(v.id)) ?? 0,
    }));
    return pageResult(items, total, query.page, query.size);
  });

  app.get('/api/ai/v1/scopes', aiOptions('metadata:read'), async (req) => {
    const query = ScopeListQuery.parse(req.query || {});
    const conditions: string[] = [];
    const params: Array<string | number> = [];
    if (query.q) {
      conditions.push("s.domain LIKE ? ESCAPE '\\'");
      params.push(`%${escapeLike(query.q)}%`);
    }
    if (query.vendor_id) {
      conditions.push('s.vendor_id=?');
      params.push(query.vendor_id);
    }
    const scopeVendorIds = await allowedVendorIds(req);
    if (scopeVendorIds !== null) {
      conditions.push(
        scopeVendorIds.length
          ? `s.vendor_id IN (${scopeVendorIds.map(() => '?').join(',')})`
          : '0=1',
      );
      params.push(...scopeVendorIds);
    }
    const where = conditions.length ? `WHERE ${conditions.join(' AND ')}` : '';
    const total = await cached(
      `ai:total:scopes:${where}|${JSON.stringify(params)}`,
      AI_TOTAL_TTL_MS,
      async () =>
        (
          (await db.prepare(`SELECT COUNT(*) AS count FROM scopes s ${where}`).get(...params)) as {
            count: number;
          }
        ).count,
    );
    const rows = (await db
      .prepare(
        `SELECT s.id,s.domain,s.vendor_id,s.created_at,v.name AS vendor_name
      FROM scopes s LEFT JOIN vendors v ON v.id=s.vendor_id ${where}
      ORDER BY s.id DESC LIMIT ? OFFSET ?`,
      )
      .all(...params, query.size, (query.page - 1) * query.size)) as Array<{
      id: number;
      domain: string;
      vendor_id: number | null;
      created_at: string;
      vendor_name: string | null;
    }>;
    const scopeAssetCounts = new Map<number, number>();
    if (rows.length) {
      const ph = rows.map(() => '?').join(',');
      const aRows = (await db
        .prepare(`SELECT scope_id, COUNT(*) AS c FROM assets_visible WHERE scope_id IN (${ph}) GROUP BY scope_id`)
        .all(...rows.map((r) => r.id))) as Array<{ scope_id: number; c: number }>;
      for (const r of aRows) scopeAssetCounts.set(Number(r.scope_id), Number(r.c));
    }
    const items = rows.map((s) => ({
      ...s,
      assets: scopeAssetCounts.get(Number(s.id)) ?? 0,
    }));
    return pageResult(items, total, query.page, query.size);
  });

  app.get('/api/ai/v1/tasks', aiOptions('metadata:read'), async (req) => {
    const query = TaskListQuery.parse(req.query || {});
    ensureRawAccess(req, query.include_raw);
    // 与 /api/tasks 同样的判断：任务没有 vendor 维度，targets 里直接写着别家域名。
    if ((await allowedVendorIds(req)) !== null) return pageResult([], 0, query.page, query.size);
    const conditions = ['1=1'];
    const params: Array<string | number> = [];
    if (query.q) {
      conditions.push("(name LIKE ? ESCAPE '\\' OR targets LIKE ? ESCAPE '\\')");
      const value = `%${escapeLike(query.q)}%`;
      params.push(value, value);
    }
    if (query.status) {
      conditions.push('status=?');
      params.push(query.status);
    }
    if (query.source) {
      conditions.push('source=?');
      params.push(query.source);
    }
    const where = conditions.join(' AND ');
    const total = query.include_total ? await cached(
      `ai:total:tasks:${where}|${JSON.stringify(params)}`,
      AI_TOTAL_TTL_MS,
      async () =>
        (
          (await db
            .prepare(`SELECT COUNT(*) AS count FROM tasks WHERE ${where}`)
            .get(...params)) as { count: number }
        ).count,
    ): null;
    const rawColumn = query.include_raw ? ',raw' : '';
    const items = (
      (await db
        .prepare(
          `SELECT id,ext_id,source,name,targets,node,status,progress,found,
        created_at,updated_at${rawColumn} FROM tasks WHERE ${where}
      ORDER BY updated_at DESC,id DESC LIMIT ? OFFSET ?`,
        )
        .all(...params, query.size + (query.include_total ? 0 : 1), (query.page - 1) * query.size)) as Array<Record<string, any>>
    ).map(decorateTask);
    return pageResult(items, total, query.page, query.size);
  });

  app.get('/api/ai/v1/paths', aiOptions('intelligence:read'), async (req) => {
    const query = IntelligenceListQuery.parse(req.query || {});
    ensureRawAccess(req, query.include_raw);
    // 这两条查询（total 与列表）本来就 JOIN 了 assets，直接加一条 vendor 条件即可。
    const pathVendorIds = await allowedVendorIds(req);
    const pathScope = vendorScopeSql(pathVendorIds);
    const needsAssetJoin = pathVendorIds !== null || Boolean(query.host);
    const conditions = [pathScope.sql];
    const params: Array<string | number> = [...pathScope.params];
    if (query.q) {
      conditions.push("(p.path LIKE ? ESCAPE '\\' OR p.url LIKE ? ESCAPE '\\')");
      const value = `%${escapeLike(query.q)}%`;
      params.push(value, value);
    }
    if (query.host) {
      conditions.push('a.host=?');
      params.push(query.host.toLowerCase());
    }
    if (query.source) {
      conditions.push('p.source=?');
      params.push(query.source.toLowerCase());
    }
    if (query.asset_id) {
      conditions.push('p.asset_id=?');
      params.push(query.asset_id);
    }
    if (query.updated_after) {
      conditions.push('datetime(p.last_seen)>=datetime(?)');
      params.push(query.updated_after);
    }
    const where = conditions.join(' AND ');
    const total = query.include_total ? await cached(
      `ai:total:paths:${where}|${JSON.stringify(params)}`,
      AI_TOTAL_TTL_MS,
      async () =>
        (
          (await db
            .prepare(
              `SELECT COUNT(*) AS count FROM asset_paths p
        ${needsAssetJoin ? 'JOIN assets_visible a ON a.id=p.asset_id' : ''} WHERE ${where}`,
            )
            .get(...params)) as { count: number }
        ).count,
    ): null;
    const metadataColumn = query.include_raw ? ',p.metadata' : '';
    const items = (
      (await db
        .prepare(
          `WITH selected AS MATERIALIZED (
        SELECT p.id,p.asset_id,p.last_seen FROM asset_paths p
        ${needsAssetJoin ? 'JOIN assets_visible a ON a.id=p.asset_id' : ''} WHERE ${where}
        ORDER BY p.last_seen DESC,p.id DESC LIMIT ? OFFSET ?
      ) SELECT p.id,p.asset_id,p.source,p.url,p.path,p.query_string,
        p.status_code,p.title,p.body_size,p.risk,p.first_seen,p.last_seen,p.seen_count,
        a.host,a.domain${metadataColumn}
      FROM selected page JOIN asset_paths p ON p.id=page.id JOIN assets_visible a ON a.id=p.asset_id
      ORDER BY page.last_seen DESC,page.id DESC`,
        )
        .all(...params, query.size + (query.include_total ? 0 : 1), (query.page - 1) * query.size)) as Array<Record<string, any>>
    ).map((item) => {
      if ('metadata' in item) item.metadata = parseJson(item.metadata);
      return item;
    });
    return pageResult(items, total, query.page, query.size);
  });

  app.get('/api/ai/v1/javascript', aiOptions('intelligence:read'), async (req) => {
    const query = JavascriptQuery.parse(req.query || {});
    ensureRawAccess(req, query.include_raw);
    // asset_javascript 自己没有 vendor 维度，两条查询也都不 JOIN assets_visible，
    // 受限时补一个 JOIN（asset_id 指向主键，多对一，不会增行）。
    const jsVendorIds = await allowedVendorIds(req);
    const jsAssetJoin = jsVendorIds === null ? '' : 'JOIN assets_visible ja ON ja.id=j.asset_id';
    const conditions = ['1=1'];
    const params: Array<string | number> = [];
    if (jsVendorIds !== null) {
      conditions.push(
        jsVendorIds.length ? `ja.vendor_id IN (${jsVendorIds.map(() => '?').join(',')})` : '0=1',
      );
      params.push(...jsVendorIds);
    }
    if (query.q) {
      conditions.push("(j.url LIKE ? ESCAPE '\\' OR j.file_name LIKE ? ESCAPE '\\')");
      const value = `%${escapeLike(query.q)}%`;
      params.push(value, value);
    }
    if (query.host) {
      conditions.push('j.host=?');
      params.push(query.host.toLowerCase());
    }
    if (query.source) {
      conditions.push('j.source=?');
      params.push(query.source.toLowerCase());
    }
    if (query.asset_id) {
      conditions.push('j.asset_id=?');
      params.push(query.asset_id);
    }
    if (query.updated_after) {
      conditions.push('datetime(j.last_seen)>=datetime(?)');
      params.push(query.updated_after);
    }
    if (query.key_only) conditions.push('j.is_key=1');
    if(!query.include_noise)conditions.push("j.noise_reason=''");
    const where = conditions.join(' AND ');
    const total = query.include_total ? await cached(
      `ai:total:javascript:${where}|${JSON.stringify(params)}`,
      AI_TOTAL_TTL_MS,
      async () =>
        (
          (await db
            .prepare(
              `SELECT COUNT(*) AS count FROM asset_javascript j ${jsAssetJoin} WHERE ${where}`,
            )
            .get(...params)) as { count: number }
        ).count,
    ): null;
    const metadataColumn = query.include_raw ? ',j.metadata' : '';
    const items = (
      (await db
        .prepare(
          `SELECT j.id,j.asset_id,j.source,j.url,j.host,j.file_name,j.kind,
        j.is_key,j.key_score,j.reasons,j.size,j.content_hash,j.sourcemap_url,j.endpoint_count,
        j.first_seen,j.last_seen,j.seen_count,j.noise_reason${metadataColumn}
      FROM asset_javascript j ${jsAssetJoin} WHERE ${where}
      ORDER BY j.is_key DESC,j.key_score DESC,j.last_seen DESC,j.id DESC LIMIT ? OFFSET ?`,
        )
        .all(...params, query.size + (query.include_total ? 0 : 1), (query.page - 1) * query.size)) as Array<Record<string, any>>
    ).map((item) => ({
      ...item,
      is_key: Boolean(item.is_key),
      reasons: parseJson(item.reasons) || [],
      ...('metadata' in item ? { metadata: parseJson(item.metadata) } : {}),
    }));
    return pageResult(items, total, query.page, query.size);
  });

  app.get('/api/ai/v1/changes', aiOptions('intelligence:read'), async (req) => {
    const query = ChangeQuery.parse(req.query || {});
    // 列表本来就 JOIN 了 assets a，但 total 没有 —— 受限时两条都要带上，否则总数会把
    // 别家的变更也数进去。
    const changeVendorIds = await allowedVendorIds(req);
    const changeJoin = changeVendorIds === null ? '' : 'JOIN assets_visible a ON a.id=c.asset_id';
    const conditions = ['1=1'];
    const params: Array<string | number> = [];
    if (changeVendorIds !== null) {
      conditions.push(
        changeVendorIds.length
          ? `a.vendor_id IN (${changeVendorIds.map(() => '?').join(',')})`
          : '0=1',
      );
      params.push(...changeVendorIds);
    }
    if (query.asset_id) {
      conditions.push('c.asset_id=?');
      params.push(query.asset_id);
    }
    if (query.field) {
      conditions.push('c.field_name=?');
      params.push(query.field);
    }
    if (query.updated_after) {
      conditions.push('datetime(c.detected_at)>=datetime(?)');
      params.push(query.updated_after);
    }
    const where = conditions.join(' AND ');
    const total = query.include_total ? await cached(
      `ai:total:changes:${where}|${JSON.stringify(params)}`,
      AI_TOTAL_TTL_MS,
      async () =>
        (
          (await db
            .prepare(`SELECT COUNT(*) AS count FROM asset_changes c ${changeJoin} WHERE ${where}`)
            .get(...params)) as { count: number }
        ).count,
    ): null;
    const items = (
      (await db
        .prepare(
          `SELECT c.id,c.asset_id,c.observation_id,c.source,c.field_name,
        c.old_value,c.new_value,c.detected_at,a.host,a.domain,a.url
      FROM asset_changes c JOIN assets_visible a ON a.id=c.asset_id WHERE ${where}
      ORDER BY c.detected_at DESC,c.id DESC LIMIT ? OFFSET ?`,
        )
        .all(...params, query.size + (query.include_total ? 0 : 1), (query.page - 1) * query.size)) as Array<Record<string, any>>
    ).map((item) => ({
      ...item,
      old_value: parseJson(item.old_value),
      new_value: parseJson(item.new_value),
    }));
    return pageResult(items, total, query.page, query.size);
  });
}
