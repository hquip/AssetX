import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import { z } from 'zod';
import { requireAuth } from '../auth';
import { db } from '../db';
import { assertEntityExists, assertScopeMatchesVendor, tx } from '../lib/store';

const selectorSchema = z
  .object({
    hosts: z.array(z.string().trim().min(1).max(512)).min(1).max(500).optional(),
    ids: z.array(z.number().int().positive()).min(1).max(2_000).optional(),
    action: z.enum(['update', 'delete']).default('update'),
    tags: z.array(z.string().trim().min(1).max(128)).max(64).optional(),
    tag_mode: z.enum(['add', 'remove', 'replace']).default('add'),
    vendor_id: z.number().int().positive().nullable().optional(),
    scope_id: z.number().int().positive().nullable().optional(),
    risk: z.enum(['critical', 'high', 'medium', 'low', 'info']).optional(),
  })
  .superRefine((value, context) => {
    if (Boolean(value.hosts) === Boolean(value.ids)) {
      context.addIssue({
        code: z.ZodIssueCode.custom,
        message: 'hosts 或 ids 必须且只能提供一个',
        path: ['hosts'],
      });
    }
    if (
      value.action === 'update' &&
      value.tags === undefined &&
      value.vendor_id === undefined &&
      value.scope_id === undefined &&
      value.risk === undefined
    ) {
      context.addIssue({
        code: z.ZodIssueCode.custom,
        message: '没有可更新字段',
        path: ['action'],
      });
    }
  });

type SelectedAsset = {
  id: number;
  host: string | null;
  tags: string | null;
  vendor_id: number | null;
  scope_id: number | null;
};

async function requireAssetManager(req: FastifyRequest, reply: FastifyReply) {
  await requireAuth(req, reply);
  if (reply.sent) return;
  if (!['admin', 'operator'].includes(String((req as any).user?.role))) {
    return reply.code(403).send({ error: 'forbidden' });
  }
}

function parseTags(value: string | null): string[] {
  if (!value) return [];
  try {
    const parsed = JSON.parse(value);
    return Array.isArray(parsed)
      ? parsed
          .map(String)
          .map((tag) => tag.trim())
          .filter(Boolean)
      : [];
  } catch {
    return [];
  }
}

function updatedTags(
  current: string | null,
  incoming: string[],
  mode: 'add' | 'remove' | 'replace',
): string[] {
  const normalized = [...new Set(incoming.map((tag) => tag.trim()).filter(Boolean))];
  if (mode === 'replace') return normalized;
  const existing = parseTags(current);
  if (mode === 'remove') {
    const removed = new Set(normalized);
    return existing.filter((tag) => !removed.has(tag));
  }
  return [...new Set([...existing, ...normalized])];
}

async function selectedAssets(hosts?: string[], ids?: number[]): Promise<SelectedAsset[]> {
  if (hosts) {
    const values = [...new Set(hosts.map((host) => host.toLowerCase()))];
    const placeholders = values.map(() => '?').join(',');
    return (await db
      .prepare(
        `SELECT id,host,tags,vendor_id,scope_id FROM assets_visible WHERE lower(host) IN (${placeholders})`,
      )
      .all(...values)) as SelectedAsset[];
  }
  const values = [...new Set(ids || [])];
  const placeholders = values.map(() => '?').join(',');
  const rows = (await db
    .prepare(`SELECT id,host,tags,vendor_id,scope_id FROM assets_visible WHERE id IN (${placeholders})`)
    .all(...values)) as SelectedAsset[];
  if (rows.length !== values.length) {
    throw Object.assign(new Error('部分资产不存在'), { statusCode: 404 });
  }
  return rows;
}

export default async function assetsBulkRoutes(app: FastifyInstance) {
  app.post('/api/assets/bulk', { preHandler: requireAssetManager }, async (req, reply) => {
    const body = selectorSchema.parse(req.body || {});
    const rows = await selectedAssets(body.hosts, body.ids);
    if (!rows.length) return reply.code(404).send({ error: 'not found' });
    if (rows.length > 20_000) {
      return reply.code(400).send({ error: '单次最多修改 20000 条资产' });
    }

    if (body.action === 'delete') {
      const remove = db.prepare('DELETE FROM assets WHERE id=?');
      const deleted = await tx(async () => {
        let count = 0;
        for (const row of rows) count += Number((await remove.run(row.id)).changes);
        return count;
      });
      return { ok: true, action: 'delete', matched: rows.length, deleted };
    }

    if (body.vendor_id !== undefined && body.vendor_id !== null) {
      await assertEntityExists('vendors', body.vendor_id, 'vendor_id');
    }
    if (body.scope_id !== undefined && body.scope_id !== null) {
      await assertEntityExists('scopes', body.scope_id, 'scope_id');
    }

    for (const row of rows) {
      const vendorId = body.vendor_id === undefined ? row.vendor_id : body.vendor_id;
      const scopeId = body.scope_id === undefined ? row.scope_id : body.scope_id;
      await assertScopeMatchesVendor(scopeId, vendorId);
    }

    const setRisk = db.prepare("UPDATE assets SET risk=?,extra=jsonb_set(CAST(COALESCE(extra,'{}') AS jsonb),'{risk_review}',CAST(? AS jsonb),true)::text WHERE id=?");
    const setTags = db.prepare('UPDATE assets SET tags=? WHERE id=?');
    const setVendor = db.prepare('UPDATE assets SET vendor_id=? WHERE id=?');
    const setScope = db.prepare('UPDATE assets SET scope_id=? WHERE id=?');
    const updated = await tx(async () => {
      for (const row of rows) {
        if (body.risk !== undefined) await setRisk.run(body.risk,JSON.stringify({kind:'manual',level:body.risk,reviewed_at:new Date().toISOString(),reviewed_by:(req as any).user.uid}),row.id);
        if (body.tags !== undefined) {
          await setTags.run(
            JSON.stringify(updatedTags(row.tags, body.tags, body.tag_mode)),
            row.id,
          );
        }
        if (body.vendor_id !== undefined) await setVendor.run(body.vendor_id, row.id);
        if (body.scope_id !== undefined) await setScope.run(body.scope_id, row.id);
      }
      return rows.length;
    });

    return {
      ok: true,
      action: 'update',
      matched: rows.length,
      updated,
      hosts: new Set(rows.map((row) => row.host).filter(Boolean)).size,
    };
  });
}
