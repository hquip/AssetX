import type { FastifyInstance } from 'fastify';
import { z } from 'zod';
import { db } from '../db';
import { requireAuth, requireOperator } from '../auth';
import { invalidateEntityCounts } from '../lib/entityCounts';
import { overviewAggregates } from '../lib/overviewSnapshot';
import { ensureVendor, tx } from '../lib/store';
import { allowedVendorIds, canSeeVendor } from '../lib/vendorScope';

const positiveId = z.coerce.number().int().positive();
const VendorRegion = z.enum(['domestic', 'foreign']);

export default async function vendorRoutes(app: FastifyInstance) {
  app.get('/api/vendors', { preHandler: requireAuth }, async (req) => {
    const query = z
      .object({
        q: z.string().trim().max(512).optional(),
        region: VendorRegion.optional(),
        platform: z.string().trim().max(128).optional(),
        page: z.coerce.number().int().min(1).max(1_000_000).optional(),
        size: z.coerce.number().int().min(1).max(200).optional(),
      })
      .parse(req.query || {});
    const q = query.q || '';
    // 备注里放的是 SRC 名 / 内部代号，按代号找厂商和按名字找一样常用。
    const cond: string[] = [];
    const params: any[] = [];
    if (q) {
      cond.push('(v.name LIKE ? OR v.note LIKE ?)');
      params.push('%' + q + '%', '%' + q + '%');
    }
    if (query.region) {
      cond.push('v.region=?');
      params.push(query.region);
    }
    if (query.platform) {
      cond.push('v.platform=?');
      params.push(query.platform);
    }
    // 受限账号在这里只看得到自己挑中的 SRC。挑选时要浏览的全量厂商目录走
    // /api/me/src/vendors，那边只给名字和资产数、不给资产。
    const scopeIds = await allowedVendorIds(req);
    if (scopeIds !== null) {
      cond.push(scopeIds.length ? `v.id IN (${scopeIds.map(() => '?').join(',')})` : '0=1');
      params.push(...scopeIds);
    }
    const where = cond.length ? 'WHERE ' + cond.join(' AND ') : '';
    const paged = query.page !== undefined || query.size !== undefined;
    const page = query.page ?? 1;
    const size = query.size ?? 30;
    const suffix = paged ? ' LIMIT ? OFFSET ?' : '';
    const listParams = paged ? [...params, size, (page - 1) * size] : params;
    // The unpaged endpoint is used by the asset-library filter and the scope
    // editor. Those consumers only need the identity fields; returning every
    // note and cached count turns 867 rows into a 1MB+ first-paint payload.
    // Keep the paginated management endpoint unchanged.
    if (!paged) {
      const items = await db
        .prepare(
          `SELECT v.id,v.name,v.region,v.platform FROM vendors v ${where} ORDER BY v.id DESC`,
        )
        .all(...params);
      return { items };
    }
    // Page first, then count only the displayed vendors via existing indexes.
    // This avoids computing every vendor and every scope on a cold cache.
    const rows = (await db
      .prepare(`SELECT v.* FROM vendors v ${where} ORDER BY v.id DESC${suffix}`)
      .all(...listParams)) as any[];
    const vendorIds = rows.map((v) => v.id);
    const scopeCounts = new Map<number, number>();
    const overview = vendorIds.length ? await overviewAggregates() : null;
    if (vendorIds.length) {
      const ph = vendorIds.map(() => '?').join(',');
      const sRows = (await db
        .prepare(
          `SELECT vendor_id, COUNT(*) c FROM scopes WHERE vendor_id IN (${ph}) GROUP BY vendor_id`,
        )
        .all(...vendorIds)) as Array<{ vendor_id: number; c: number }>;
      for (const r of sRows) scopeCounts.set(Number(r.vendor_id), Number(r.c));
    }
    const items = rows.map((v) => ({
      ...v,
      assets: overview?.vendors[String(v.id)]?.total ?? 0,
      scopes: scopeCounts.get(Number(v.id)) ?? 0,
    }));
    const total = (
      (await db.prepare(`SELECT COUNT(*) c FROM vendors v ${where}`).get(...params)) as any
    ).c;
    return { items, total, page, size };
  });

  app.get('/api/vendors/:id', { preHandler: requireAuth }, async (req, reply) => {
    const id = positiveId.parse((req.params as any).id);
    if (!canSeeVendor(await allowedVendorIds(req), id))
      return reply.code(404).send({ error: 'not found' });
    const row = await db
      .prepare(
        `SELECT v.*,
        (SELECT COUNT(*) FROM assets_visible a WHERE a.vendor_id=v.id) AS assets,
        (SELECT COUNT(*) FROM scopes s WHERE s.vendor_id=v.id) AS scopes
       FROM vendors v WHERE v.id=?`,
      )
      .get(id);
    if (!row) return reply.code(404).send({ error: 'not found' });
    return row;
  });

  app.post('/api/vendors', { preHandler: requireOperator }, async (req) => {
    const b = z
      .object({
        name: z.string().trim().min(1).max(256),
        note: z.string().trim().max(4096).optional(),
        region: VendorRegion.optional(),
        platform: z.string().trim().max(128).optional(),
      })
      .parse(req.body);
    const id = await ensureVendor(b.name, b.note || '');
    if (b.note) await db.prepare('UPDATE vendors SET note=? WHERE id=?').run(b.note, id);
    if (b.region !== undefined)
      await db.prepare('UPDATE vendors SET region=? WHERE id=?').run(b.region, id);
    if (b.platform !== undefined)
      await db.prepare('UPDATE vendors SET platform=? WHERE id=?').run(b.platform, id);
    invalidateEntityCounts();
    return { id };
  });

  app.patch('/api/vendors/:id', { preHandler: requireOperator }, async (req, reply) => {
    const id = positiveId.parse((req.params as any).id);
    const exist = await db.prepare('SELECT id FROM vendors WHERE id=?').get(id);
    if (!exist) return reply.code(404).send({ error: 'not found' });
    const b = z
      .object({
        name: z.string().trim().min(1).max(256).optional(),
        note: z.string().trim().max(4096).optional(),
        region: VendorRegion.optional(),
        platform: z.string().trim().max(128).optional(),
      })
      .parse(req.body || {});
    if (b.name !== undefined) {
      const duplicate = await db
        .prepare('SELECT id FROM vendors WHERE name=? AND id<>?')
        .get(b.name, id);
      if (duplicate) return reply.code(409).send({ error: 'vendor already exists' });
    }
    if (b.name !== undefined)
      await db.prepare('UPDATE vendors SET name=? WHERE id=?').run(b.name.trim(), id);
    if (b.note !== undefined)
      await db.prepare('UPDATE vendors SET note=? WHERE id=?').run(b.note, id);
    if (b.region !== undefined)
      await db.prepare('UPDATE vendors SET region=? WHERE id=?').run(b.region, id);
    if (b.platform !== undefined)
      await db.prepare('UPDATE vendors SET platform=? WHERE id=?').run(b.platform, id);
    return { ok: true };
  });

  app.delete('/api/vendors/:id', { preHandler: requireOperator }, async (req) => {
    const id = positiveId.parse((req.params as any).id);
    await tx(async () => {
      await db.prepare('UPDATE assets SET vendor_id=NULL WHERE vendor_id=?').run(id);
      await db.prepare('UPDATE scopes SET vendor_id=NULL WHERE vendor_id=?').run(id);
      await db.prepare('DELETE FROM vendors WHERE id=?').run(id);
    });
    invalidateEntityCounts();
    return { ok: true };
  });
}
