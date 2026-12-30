import type { FastifyInstance } from 'fastify';
import { z } from 'zod';
import { db } from '../db';
import { requireAuth, requireOperator } from '../auth';
import { ASSET_SORTABLE, assetFilters } from '../lib/assetsQuery';
import { CSV_COLUMNS, CSV_TEMPLATE, csvRowToAsset, parseCsv, toCsv } from '../lib/csv';
import { ingestBatch } from '../lib/ingest';
import { assertEntityExists, assertScopeMatchesVendor, tx } from '../lib/store';
import { cached, invalidateCache } from '../lib/queryCache';
import { canUseGlobalAssetCount } from '../lib/listCount';
import { allowedVendorIds, canSeeVendor, vendorScopeFor, vendorScopeSql } from '../lib/vendorScope';

const LIST_SQL = `SELECT a.*, v.name AS vendor_name, s.domain AS scope_domain
  FROM assets_visible a
  LEFT JOIN vendors v ON v.id=a.vendor_id
  LEFT JOIN scopes s ON s.id=a.scope_id`;

// 分页的 total 与翻页无关：同一组过滤条件翻到第几页，总数都是那一个。但它每页都要重算一次，
// 而带搜索词时 5 路 LIKE 用不上索引（前导 % 决定的），只能扫完 56 万行 assets ——
// 热缓存实测 217ms、冷缓存 1535ms，翻到第 5 页就白白重复付 5 次。
// node:sqlite 是同步的，这笔开销是把整个 API 冻住的那种。按过滤条件缓存 30 秒，
// 翻页、来回改排序、同一个搜索词再搜一次都直接命中。
const TOTAL_TTL_MS = 30_000;

const positiveId = z.coerce.number().int().positive();
const assetQuery = z
  .object({
    q: z.string().max(2048).optional(),
    page: z.coerce.number().int().min(1).max(1_000_000).default(1),
    size: z.coerce.number().int().min(1).max(200).default(50),
    source: z.string().trim().max(64).optional(),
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
 'app', 'miniapp', 'wechat',
      ])
      .optional(),
    risk: z.enum(['critical', 'high', 'medium', 'low', 'info']).optional(),
    risks: z.string().max(256).optional(),
    vendor_id: positiveId.optional(),
    scope_id: positiveId.optional(),
    task_id: positiveId.optional(),
    status: z.coerce.number().int().min(100).max(599).optional(),
    sort: z.enum(['last_seen', 'first_seen', 'status_code', 'port', 'host', 'risk']).optional(),
    dir: z.enum(['asc', 'desc', 'ASC', 'DESC']).optional(),
    format: z.enum(['json', 'csv']).optional(),
    limit: z.coerce.number().int().min(1).max(20000).optional(),
    include_total: z.preprocess(value => value === undefined ? true :
      value === true || value === '1' || value === 'true' ? true :
      value === false || value === '0' || value === 'false' ? false : value,z.boolean()),
  })
  .passthrough();

function parseJson(v: any) {
  if (typeof v !== 'string') return v;
  try {
    return JSON.parse(v);
  } catch {
    return v;
  }
}

function decorate(row: any) {
  if (!row) return row;
  row.frameworks = parseJson(row.frameworks);
  row.tags = parseJson(row.tags);
  row.cert = parseJson(row.cert);
  row.extra = parseJson(row.extra);
  row.raw = parseJson(row.raw);
  return row;
}

function relatedWhere(row: any) {
  const cond: string[] = ['id<>?'];
  const params: any[] = [row.id];
  const ors: string[] = [];
  if (row.host) {
    ors.push('host=?');
    params.push(row.host);
  }
  if (row.ip) {
    ors.push('ip=?');
    params.push(row.ip);
  }
  if (row.domain) {
    ors.push('domain=?');
    params.push(row.domain);
  }
  if (ors.length) cond.push('(' + ors.join(' OR ') + ')');
  else cond.push('0');
  return { sql: cond.join(' AND '), params };
}

export default async function assetRoutes(app: FastifyInstance) {
  app.get('/api/assets', { preHandler: requireAuth }, async (req) => {
    const qp = assetQuery.parse(req.query || {});
    const { page, size } = qp;
    const take = size + (qp.include_total ? 0 : 1);
    const { whereSql, params } = assetFilters(qp, await vendorScopeFor(req));
    const sortCol = qp.sort ? ASSET_SORTABLE[qp.sort] : 'a.last_seen';
    const dir = String(qp.dir || 'desc').toLowerCase() === 'asc' ? 'ASC' : 'DESC';
    if(qp.q?.trim()) return db.transaction(async()=>{
      // A lossy GIN bitmap and a recent-first LIMIT can revisit millions of
      // hidden candidates. Materialize the filtered IDs once, then count/sort
      // the small visible set in the same snapshot. Memory is request-local.
      await db.exec("SET LOCAL work_mem='64MB'");
      await db.exec("SET LOCAL statement_timeout='15000'");
      const nulls=dir==='ASC'?'FIRST':'LAST';
      const result=await db.prepare(`WITH matched AS MATERIALIZED (
        SELECT a.id,${sortCol} sort_key FROM assets_visible a WHERE ${whereSql}
      ),selected AS (
        SELECT id,row_number() OVER(ORDER BY sort_key ${dir} NULLS ${nulls},id ${dir} NULLS ${nulls}) ord
        FROM matched ORDER BY sort_key ${dir} NULLS ${nulls},id ${dir} NULLS ${nulls} LIMIT ? OFFSET ?
      ) SELECT ${qp.include_total ? '(SELECT count(*) FROM matched)' : 'NULL::bigint'} total,
        COALESCE((SELECT jsonb_agg(row_to_json(item) ORDER BY item.ord) FROM (
          SELECT a.*,v.name vendor_name,s.domain scope_domain,p.ord
          FROM selected p JOIN assets_visible a ON a.id=p.id
          LEFT JOIN vendors v ON v.id=a.vendor_id LEFT JOIN scopes s ON s.id=a.scope_id
        ) item),'[]'::jsonb) items`).get(...params,take,(page-1)*size);
      return {total:result.total===null?null:Number(result.total),page,size,
        total_exact:qp.include_total,
        has_more:qp.include_total?page*size<Number(result.total):result.items.length>size,
        items:result.items.slice(0,size).map(({ord,...row}:any)=>decorate(row))};
    });
    const counter = qp.include_total && canUseGlobalAssetCount(whereSql,params)
      ? await db.prepare("SELECT c FROM assetx_quality_rollup WHERE kind='total' AND vendor_id=0 AND label=''").get()
      : null;
    const total = !qp.include_total ? null : counter ? Number(counter.c) : await cached(
      `assets:total:${whereSql}|${JSON.stringify(params)}`,
      TOTAL_TTL_MS,
      async () =>
        (
          (await db
            .prepare(`SELECT COUNT(*) c FROM assets_visible a WHERE ${whereSql}`)
            .get(...params)) as any
        ).c,
    );
    // 分页列表:先只对(排序键, id)选出本页的 id 再回表取详情，避免把 a.*(含 raw/extra/cert 等大 JSON 列)
    // 整表搬进排序缓冲。按风险(CASE 表达式)排序时最明显：35k 行从 ~1.5s 降到 ~90ms。附加 a.id 作稳定
    // tiebreaker，保证排序键相同的行翻页不重不漏。
    const items = (
      await db
        .prepare(
          `SELECT a.*, v.name AS vendor_name, s.domain AS scope_domain
         FROM assets_visible a
         JOIN (
           SELECT a.id FROM assets_visible a
           WHERE ${whereSql}
           ORDER BY ${sortCol} ${dir}, a.id ${dir}
           LIMIT ? OFFSET ?
         ) pick ON pick.id=a.id
         LEFT JOIN vendors v ON v.id=a.vendor_id
         LEFT JOIN scopes s ON s.id=a.scope_id
        ORDER BY ${sortCol} ${dir}, a.id ${dir}`,
        )
        .all(...params, take, (page - 1) * size)
    ).map(decorate);
    return { total, page, size, total_exact:qp.include_total,
      has_more:total===null?items.length>size:page*size<total,items:items.slice(0,size) };
  });

  app.get('/api/assets/export', { preHandler: requireAuth }, async (req, reply) => {
    const qp = assetQuery.parse(req.query || {});
    const format = qp.format || 'json';
    const limit = qp.limit || 5000;
    const { whereSql, params } = assetFilters(qp, await vendorScopeFor(req));
    const sortCol = qp.sort ? ASSET_SORTABLE[qp.sort] : 'a.last_seen';
    const dir = String(qp.dir || 'desc').toLowerCase() === 'asc' ? 'ASC' : 'DESC';
    const rows = (
      await db
        .prepare(`${LIST_SQL} WHERE ${whereSql} ORDER BY ${sortCol} ${dir} LIMIT ?`)
        .all(...params, limit)
    ).map(decorate);

    const stamp = new Date().toISOString().slice(0, 10);
    if (format === 'csv') {
      const csv = toCsv(
        rows.map((r: any) => ({
          ...r,
          vendor: r.vendor_name,
          scope: r.scope_domain,
          frameworks: Array.isArray(r.frameworks) ? r.frameworks.join('|') : r.frameworks,
          tags: Array.isArray(r.tags) ? r.tags.join('|') : r.tags,
        })),
        CSV_COLUMNS,
      );
      reply.header('Content-Type', 'text/csv; charset=utf-8');
      reply.header('Content-Disposition', `attachment; filename="assets-${stamp}.csv"`);
      return reply.send('\uFEFF' + csv);
    }
    reply.header('Content-Type', 'application/json; charset=utf-8');
    reply.header('Content-Disposition', `attachment; filename="assets-${stamp}.json"`);
    return reply.send(JSON.stringify({ total: rows.length, items: rows }, null, 2));
  });

  app.get('/api/assets/template.csv', { preHandler: requireAuth }, async (_req, reply) => {
    reply.header('Content-Type', 'text/csv; charset=utf-8');
    reply.header('Content-Disposition', 'attachment; filename="assets-template.csv"');
    return reply.send('\uFEFF' + CSV_TEMPLATE);
  });

  app.post('/api/assets/import', { preHandler: requireOperator }, async (req, reply) => {
    const ct = String(req.headers['content-type'] || '');
    let assets: Record<string, unknown>[] = [];
    let source = 'import';
    let vendor: string | undefined;
    let scope: string | undefined;
    let format = 'json';

    if (ct.includes('text/csv') || ct.includes('application/csv')) {
      format = 'csv';
      const text = typeof req.body === 'string' ? req.body : String(req.body ?? '');
      assets = parseCsv(text).map(csvRowToAsset);
    } else {
      const body = z
        .object({
          source: z.string().trim().min(1).max(64).optional(),
          vendor: z.string().trim().min(1).max(256).optional(),
          scope: z.string().trim().min(1).max(253).optional(),
          format: z.enum(['json', 'csv']).optional(),
          csv: z.string().optional(),
          assets: z.array(z.any()).optional(),
          items: z.array(z.any()).optional(),
        })
        .passthrough()
        .parse(req.body || {});
      source = (body.source || 'import').toLowerCase();
      vendor = body.vendor;
      scope = body.scope;
      format = (body.format || (body.csv ? 'csv' : 'json')).toLowerCase();
      if (format === 'csv' || body.csv) {
        assets = parseCsv(String(body.csv || '')).map(csvRowToAsset);
      } else {
        assets = (body.assets || body.items || []) as Record<string, unknown>[];
      }
    }
    if (!assets.length) return reply.code(400).send({ error: '没有可导入的资产' });
    if (assets.length > 20000) return reply.code(400).send({ error: '单次最多导入 20000 条' });

    const result = await ingestBatch(
      {
        source,
        vendor,
        scope,
        task: {
          name: `导入 ${format.toUpperCase()}`,
          targets: `${assets.length} rows`,
          status: 'done',
          found: assets.length,
        },
        assets: assets as any,
      },
      source,
    );
    return { ...result, format };
  });

  app.get('/api/assets/:id', { preHandler: requireAuth }, async (req, reply) => {
    const id = positiveId.parse((req.params as any).id);
    const row: any = await db.prepare(`${LIST_SQL} WHERE a.id=?`).get(id);
    if (!row) return reply.code(404).send({ error: 'not found' });
    // 不在可见 SRC 内的资产按「不存在」处理，不要用 403 —— 403 会泄露这个 id 真实存在，
    // 让人能靠遍历 id 数出别家资产的规模。
    if (!canSeeVendor(await allowedVendorIds(req), row.vendor_id)) {
      return reply.code(404).send({ error: 'not found' });
    }
    return decorate(row);
  });

  app.get('/api/assets/:id/related', { preHandler: requireAuth }, async (req, reply) => {
    const id = positiveId.parse((req.params as any).id);
    const scopeIds = await allowedVendorIds(req);
    const row: any = await db.prepare('SELECT * FROM assets_visible WHERE id=?').get(id);
    if (!row) return reply.code(404).send({ error: 'not found' });
    if (!canSeeVendor(scopeIds, row.vendor_id)) return reply.code(404).send({ error: 'not found' });
    const { sql, params } = relatedWhere(row);
    // 关联是按同 host / 同 IP / 同 domain 找的，可能跨到别家厂商，这里必须再挡一次。
    const scope = vendorScopeSql(scopeIds, '');
    const items = await db
      .prepare(
        `SELECT id,type,host,domain,ip,port,protocol,url,title,status_code,risk,source,last_seen
       FROM assets_visible WHERE ${sql} AND ${scope.sql} ORDER BY last_seen DESC LIMIT 80`,
      )
      .all(...params, ...scope.params);
    return { items };
  });

  app.patch('/api/assets/:id', { preHandler: requireOperator }, async (req, reply) => {
    const id = positiveId.parse((req.params as any).id);
    const exist = (await db
      .prepare('SELECT id,vendor_id,scope_id FROM assets_visible WHERE id=?')
      .get(id)) as { id: number; vendor_id: number | null; scope_id: number | null } | undefined;
    if (!exist) return reply.code(404).send({ error: 'not found' });
    const b = z
      .object({
        risk: z.enum(['critical', 'high', 'medium', 'low', 'info']).optional(),
        tags: z.array(z.string().trim().min(1).max(128)).max(64).nullable().optional(),
        vendor_id: z.number().int().positive().nullable().optional(),
        scope_id: z.number().int().positive().nullable().optional(),
      })
      .parse(req.body || {});
    const vendorId = b.vendor_id === undefined ? exist.vendor_id : b.vendor_id;
    const scopeId = b.scope_id === undefined ? exist.scope_id : b.scope_id;
    if (vendorId !== null) await assertEntityExists('vendors', vendorId, 'vendor_id');
    if (scopeId !== null) await assertEntityExists('scopes', scopeId, 'scope_id');
    await assertScopeMatchesVendor(scopeId, vendorId);
    await tx(async () => {
      if (b.risk !== undefined) {
        const review = {kind:'manual',level:b.risk,reviewed_at:new Date().toISOString(),reviewed_by:(req as any).user.uid};
        await db.prepare("UPDATE assets SET risk=?,extra=jsonb_set(CAST(COALESCE(extra,'{}') AS jsonb),'{risk_review}',CAST(? AS jsonb),true)::text WHERE id=?").run(b.risk,JSON.stringify(review),id);
      }
      if (b.tags !== undefined)
        await db.prepare('UPDATE assets SET tags=? WHERE id=?').run(JSON.stringify(b.tags), id);
      if (b.vendor_id !== undefined)
        await db.prepare('UPDATE assets SET vendor_id=? WHERE id=?').run(b.vendor_id, id);
      if (b.scope_id !== undefined)
        await db.prepare('UPDATE assets SET scope_id=? WHERE id=?').run(b.scope_id, id);
    });
    // 改了风险等级/归属就会改变总览与列表 total，清掉缓存让下次请求立刻看到新数字。
    invalidateCache();
    return { ok: true };
  });

  app.delete('/api/assets/:id', { preHandler: requireOperator }, async (req) => {
    const id = positiveId.parse((req.params as any).id);
    await db.prepare('DELETE FROM assets WHERE id=?').run(id);
    invalidateCache();
    return { ok: true };
  });
}
