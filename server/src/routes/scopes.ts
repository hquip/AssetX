import type { FastifyInstance } from 'fastify';
import { z } from 'zod';
import { db } from '../db';
import { requireAuth, requireOperator } from '../auth';
import { entityCounts, invalidateEntityCounts } from '../lib/entityCounts';
import { assertEntityExists, ensureScope, tx } from '../lib/store';
import { allowedVendorIds } from '../lib/vendorScope';
import { scopeDomain } from '../lib/scopeDomain';

const positiveId = z.coerce.number().int().positive();

export default async function scopeRoutes(app: FastifyInstance) {
  app.get('/api/scopes', { preHandler: requireAuth }, async (req) => {
    const query = z
      .object({
        q: z.string().trim().max(512).optional(),
        // 资产库筛选器改成可搜索下拉后，用 ?id= 精确回填「当前已选中的那个根域」的名字
        // （分享/刷新链接时，前端手里只有 scope_id，没有 domain 文本）。
        id: positiveId.optional(),
        vendor_id: positiveId.optional(),
        page: z.coerce.number().int().min(1).max(1_000_000).optional(),
        size: z.coerce.number().int().min(1).max(200).optional(),
      })
      .parse(req.query || {});
    const q = query.q || '';
    const vendorId = query.vendor_id;
    const cond: string[] = [];
    const params: any[] = [];
    if (q) {
      cond.push('s.domain LIKE ?');
      params.push('%' + q + '%');
    }
    if (query.id) {
      cond.push('s.id=?');
      params.push(query.id);
    }
    if (vendorId) {
      cond.push('s.vendor_id=?');
      params.push(vendorId);
    }
    // 根域名本身就是「某个 SRC 的测绘范围」，受限账号只能看自己那几个；
    // 无主根域名(vendor_id IS NULL)不属于任何 SRC，一并挡掉。
    const scopeIds = await allowedVendorIds(req);
    if (scopeIds !== null) {
      cond.push(scopeIds.length ? `s.vendor_id IN (${scopeIds.map(() => '?').join(',')})` : '0=1');
      params.push(...scopeIds);
    }
    const where = cond.length ? 'WHERE ' + cond.join(' AND ') : '';
    const paged = query.page !== undefined || query.size !== undefined;
    const page = query.page ?? 1;
    const size = query.size ?? 30;
    const suffix = paged ? ' LIMIT ? OFFSET ?' : '';
    const listParams = paged ? [...params, size, (page - 1) * size] : params;
    const rows = (await db
      .prepare(
        `SELECT s.*, v.name AS vendor_name
       FROM scopes s LEFT JOIN vendors v ON v.id=s.vendor_id ${where} ORDER BY s.id DESC${suffix}`,
      )
      .all(...listParams)) as any[];
    if (paged) {
      // Management and searchable dropdowns request a small page. Count that
      // page through idx_assets_scope instead of scanning all 1.4M assets.
      const count = db.prepare('SELECT COUNT(*) c FROM assets_visible WHERE scope_id=?');
      const items = await Promise.all(
        rows.map(async (s) => ({ ...s, assets: ((await count.get(s.id)) as any).c })),
      );
      const total = (
        (await db.prepare(`SELECT COUNT(*) c FROM scopes s ${where}`).get(...params)) as any
      ).c;
      return { items, total, page, size };
    }
    // Preserve the legacy unpaged endpoint and its populated-scope filter.
    const counts = await entityCounts();
    const items = rows.map((s) => ({
      ...s,
      assets: counts.scopeAssets.get(s.id) ?? 0,
    }));
    // 不传分页参数的调用方只有资产库的筛选下拉（前端 bundle 里那个报"筛选项加载失败"的
    // useEffect），它把返回的每一条都渲染成一个原生 <option>。scopes 有 9344 行，其中
    // 7740 行(82.8%)一个资产都没挂 —— 在筛选下拉里选中它们结果必然为空，纯属白占 DOM。
    // 9344 个 option 不只是首屏慢：资产库每次改筛选/翻页触发重渲染，React 都要重新 diff
    // 这一批节点，用户实测浏览器直接弹「此页面没有响应」。按已缓存的 scopeAssets 过滤掉
    // 零资产的，节点降到 1604(-83%)、载荷 979KB->166KB，且不增加任何 SQL(counts 本来就要算)。
    // 根域名管理页走的是分页分支(前端另一个取数函数会带 page/size)，不受影响，仍是全部 9344 个。
    return { items: items.filter((s) => s.assets > 0) };
  });

  app.post('/api/scopes', { preHandler: requireOperator }, async (req) => {
    const b = z
      .object({
        domain: z.string().trim().min(1).max(253),
        vendor_id: z.number().int().positive().nullable().optional(),
      })
      .parse(req.body);
    if (b.vendor_id) await assertEntityExists('vendors', b.vendor_id, 'vendor_id');
    const id = await ensureScope(b.domain, b.vendor_id ?? null);
    if (b.vendor_id)
      await db.prepare('UPDATE scopes SET vendor_id=? WHERE id=?').run(b.vendor_id, id);
    invalidateEntityCounts();
    return { id };
  });

  app.patch('/api/scopes/:id', { preHandler: requireOperator }, async (req, reply) => {
    const id = positiveId.parse((req.params as any).id);
    const exist = await db.prepare('SELECT id FROM scopes WHERE id=?').get(id);
    if (!exist) return reply.code(404).send({ error: 'not found' });
    const b = z
      .object({
        domain: z.string().trim().min(1).max(253).optional(),
        vendor_id: z.number().int().positive().nullable().optional(),
      })
      .parse(req.body || {});
    if (b.domain !== undefined) {
      const normalized = scopeDomain(b.domain);
      if (!normalized) return reply.code(400).send({ error: '根域名格式无效，请填写完整域名' });
      b.domain = normalized;
      const duplicate = await db
        .prepare('SELECT id FROM scopes WHERE domain=? AND id<>?')
        .get(b.domain.toLowerCase(), id);
      if (duplicate) return reply.code(409).send({ error: 'scope already exists' });
    }
    if (b.vendor_id) await assertEntityExists('vendors', b.vendor_id, 'vendor_id');
    if (b.domain !== undefined)
      await db
        .prepare('UPDATE scopes SET domain=? WHERE id=?')
        .run(b.domain.trim().toLowerCase(), id);
    if (b.vendor_id !== undefined)
      await db.prepare('UPDATE scopes SET vendor_id=? WHERE id=?').run(b.vendor_id, id);
    invalidateEntityCounts(); // 改 vendor_id 会改变某个单位下的根域名数
    return { ok: true };
  });

  app.delete('/api/scopes/:id', { preHandler: requireOperator }, async (req) => {
    const id = positiveId.parse((req.params as any).id);
    await tx(async () => {
      await db.prepare('UPDATE assets SET scope_id=NULL WHERE scope_id=?').run(id);
      await db.prepare('DELETE FROM scopes WHERE id=?').run(id);
    });
    invalidateEntityCounts();
    return { ok: true };
  });
}
