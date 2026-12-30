import type { FastifyInstance } from 'fastify';
import crypto from 'node:crypto';
import { z } from 'zod';
import { db } from '../db';
import { requireAdmin } from '../auth';

const TokenSource = z
  .string()
  .trim()
  .min(1)
  .max(64)
  .regex(/^[a-zA-Z0-9._-]+$/)
  .transform((value) => value.toLowerCase());

const TokenCreateBody = z
  .object({
    name: z.string().trim().max(100).optional(),
    source: TokenSource,
  })
  .strict();

const TokenPatchBody = z
  .object({
    name: z.string().trim().max(100).optional(),
    source: TokenSource.optional(),
    enabled: z.boolean().optional(),
  })
  .strict();

const IdParams = z.object({ id: z.coerce.number().int().positive() });

export default async function tokenRoutes(app: FastifyInstance) {
  app.get('/api/tokens', { preHandler: requireAdmin }, async () => {
    const tokens = await db
      .prepare(
        `SELECT id,name,source,enabled,created_at,last_used_at,
        substr(token,1,6) || '...' || right(token,4) AS token_hint
        FROM ingest_tokens ORDER BY id`,
      )
      .all();
    return { tokens };
  });

  app.post('/api/tokens', { preHandler: requireAdmin }, async (req) => {
    const b = TokenCreateBody.parse(req.body || {});
    const token = 'ax_' + crypto.randomBytes(18).toString('hex');
    const id = (
      await db
        .prepare('INSERT INTO ingest_tokens(token,name,source) VALUES(?,?,?)')
        .run(token, b.name || '', b.source)
    ).lastInsertRowid;
    return { id: Number(id), token, name: b.name || '', source: b.source, enabled: 1 };
  });

  app.patch('/api/tokens/:id', { preHandler: requireAdmin }, async (req, reply) => {
    const b = TokenPatchBody.parse(req.body || {});
    const { id } = IdParams.parse(req.params);
    const row = await db.prepare('SELECT id FROM ingest_tokens WHERE id=?').get(id);
    if (!row) return reply.code(404).send({ error: 'not found' });
    if (b.name !== undefined)
      await db.prepare('UPDATE ingest_tokens SET name=? WHERE id=?').run(b.name, id);
    if (b.source !== undefined)
      await db.prepare('UPDATE ingest_tokens SET source=? WHERE id=?').run(b.source, id);
    if (b.enabled !== undefined) {
      await db.prepare('UPDATE ingest_tokens SET enabled=? WHERE id=?').run(b.enabled ? 1 : 0, id);
    }
    return { ok: true };
  });

  app.delete('/api/tokens/:id', { preHandler: requireAdmin }, async (req, reply) => {
    const { id } = IdParams.parse(req.params);
    const result = await db.prepare('DELETE FROM ingest_tokens WHERE id=?').run(id);
    if (!result.changes) return reply.code(404).send({ error: 'not found' });
    return { ok: true };
  });
}
