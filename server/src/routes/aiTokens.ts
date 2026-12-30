import crypto from 'node:crypto';
import type { FastifyInstance, FastifyRequest } from 'fastify';
import { z } from 'zod';
import {
  AI_SCOPES,
  digestAiToken,
  isMembershipExpired,
  requireAdmin,
  requireAuth,
  type AiScope,
} from '../auth';
import { db } from '../db';
import { withTransaction, writeAudit } from '../lib/audit';

const SELF_SERVICE_SCOPES = ['assets:read', 'metadata:read', 'intelligence:read'] as const;
const TOKEN_READ_RATE_LIMIT = { rateLimit: { max: 120, timeWindow: '1 minute' } };
const TOKEN_WRITE_RATE_LIMIT = { rateLimit: { max: 30, timeWindow: '1 minute' } };
const AiScopeSchema = z.enum(AI_SCOPES);
const SelfScopeSchema = z.enum(SELF_SERVICE_SCOPES);
const AdminScopes = z
  .array(AiScopeSchema)
  .min(1)
  .max(AI_SCOPES.length)
  .transform((items) => [...new Set(items)])
  .refine((items) => !items.includes('assets:raw') || items.includes('assets:read'), {
    message: 'assets:raw requires assets:read',
  });
const SelfScopes = z
  .array(SelfScopeSchema)
  .min(1)
  .max(SELF_SERVICE_SCOPES.length)
  .transform((items) => [...new Set(items)]);
const Name = z.string().trim().min(1).max(100);
const IdParams = z.object({ id: z.coerce.number().int().positive() });
const AdminCreateBody = z
  .object({
    name: Name,
    user_id: z.number().int().positive(),
    scopes: AdminScopes.default(['assets:read', 'metadata:read', 'intelligence:read']),
    expires_in_days: z.number().int().min(1).max(365).default(90),
  })
  .strict();
const AdminPatchBody = z
  .object({
    name: Name.optional(),
    scopes: AdminScopes.optional(),
    enabled: z.boolean().optional(),
    expires_in_days: z.number().int().min(1).max(365).optional(),
  })
  .strict()
  .refine((body) => Object.keys(body).length > 0, {
    message: '至少提供一个修改字段',
  });
const SelfCreateBody = z
  .object({
    name: Name,
    scopes: SelfScopes.default(['assets:read', 'metadata:read', 'intelligence:read']),
    expires_in_days: z.number().int().min(1).max(90).default(30),
  })
  .strict();
const SelfPatchBody = z
  .object({
    name: Name.optional(),
    enabled: z.boolean().optional(),
  })
  .strict()
  .refine((body) => Object.keys(body).length > 0, {
    message: '至少提供一个修改字段',
  });

interface BoundUser {
  id: number;
  username: string;
  role: string;
  enabled: number;
  ai_access_enabled: number;
  expire_at: string | null;
}

interface CreateTokenInput {
  name: string;
  scopes: AiScope[];
  expiresInDays: number;
  maxTokens: number;
}

function httpError(statusCode: number, message: string): Error {
  return Object.assign(new Error(message), { statusCode });
}

function actorId(req: FastifyRequest): number {
  return Number((req as any).user.uid);
}

async function getBoundUser(id: number): Promise<BoundUser | undefined> {
  return (await db
    .prepare(
      `SELECT id,username,role,enabled,ai_access_enabled,expire_at
    FROM users WHERE id=?`,
    )
    .get(id)) as BoundUser | undefined;
}

function assertUserCanUseAi(user: BoundUser | undefined): asserts user is BoundUser {
  if (!user) throw httpError(404, '用户不存在');
  if (!user.enabled) throw httpError(409, '用户已停用');
  if (user.role !== 'admin' && !user.ai_access_enabled) {
    throw httpError(403, '用户未获得 AI 接口授权');
  }
  if (isMembershipExpired(user.expire_at)) throw httpError(409, '用户会员已过期');
}

async function assertSelfServiceUser(req: FastifyRequest): Promise<BoundUser> {
  const user = await getBoundUser(actorId(req));
  assertUserCanUseAi(user);
  return user;
}

function expiresIn(days: number, user: BoundUser): string {
  const requested = Date.now() + days * 86_400_000;
  if (!user.expire_at) return new Date(requested).toISOString();
  return new Date(Math.min(requested, Date.parse(user.expire_at))).toISOString();
}

function tokenHint(token: string): string {
  return `${token.slice(0, 10)}...${token.slice(-6)}`;
}

function parseScopes(value: unknown): AiScope[] {
  if (typeof value !== 'string') return [];
  try {
    return AdminScopes.parse(JSON.parse(value));
  } catch {
    return [];
  }
}

function publicToken(row: Record<string, any>) {
  return { ...row, enabled: Boolean(row.enabled), scopes: parseScopes(row.scopes),
    api_calls: Number(row.api_calls || 0), mcp_calls: Number(row.mcp_calls || 0) };
}

async function listTokens(where = '', params: Array<string | number> = []) {
  return (
    (await db
      .prepare(
        `SELECT
      t.id,t.user_id,u.username,t.token_hint,t.name,t.scopes,t.enabled,t.expires_at,
      t.created_at,t.last_used_at,t.last_used_ip,
      COALESCE(usage.api_calls,0) AS api_calls,COALESCE(usage.mcp_calls,0) AS mcp_calls
    FROM ai_api_tokens t
    JOIN users u ON u.id=t.user_id
    LEFT JOIN (
      SELECT token_id,
        SUM(CASE WHEN channel='api' THEN calls ELSE 0 END) AS api_calls,
        SUM(CASE WHEN channel='mcp' THEN calls ELSE 0 END) AS mcp_calls
      FROM ai_call_usage_daily GROUP BY token_id
    ) usage ON usage.token_id=t.id
    ${where} ORDER BY t.id DESC`,
      )
      .all(...params)) as Array<Record<string, any>>
  ).map(publicToken);
}

async function tokenForAdmin(id: number): Promise<Record<string, any> | undefined> {
  return (await db
    .prepare(
      `SELECT t.id,t.user_id,t.name,t.scopes,t.enabled,t.expires_at,
      u.username,u.role AS user_role,u.enabled AS user_enabled,
      u.ai_access_enabled AS user_ai_access_enabled,u.expire_at AS user_expire_at
    FROM ai_api_tokens t JOIN users u ON u.id=t.user_id WHERE t.id=?`,
    )
    .get(id)) as Record<string, any> | undefined;
}

async function tokenForOwner(id: number, userId: number): Promise<Record<string, any> | undefined> {
  return (await db
    .prepare(
      `SELECT t.id,t.user_id,t.name,t.scopes,t.enabled,t.expires_at,u.username
    FROM ai_api_tokens t JOIN users u ON u.id=t.user_id
    WHERE t.id=? AND t.user_id=?`,
    )
    .get(id, userId)) as Record<string, any> | undefined;
}

async function createToken(req: FastifyRequest, user: BoundUser, input: CreateTokenInput) {
  const token = `xai_${crypto.randomBytes(32).toString('base64url')}`;
  const hint = tokenHint(token);
  const expiresAt = expiresIn(input.expiresInDays, user);
  let id = 0;
  await withTransaction(async () => {
    const count = Number(
      (
        (await db
          .prepare('SELECT COUNT(*) AS count FROM ai_api_tokens WHERE user_id=?')
          .get(user.id)) as { count: number }
      ).count,
    );
    if (count >= input.maxTokens)
      throw httpError(409, `该用户最多保留 ${input.maxTokens} 个 AI Token`);
    id = Number(
      (
        await db
          .prepare(
            `INSERT INTO ai_api_tokens(
        user_id,token_hash,token_hint,name,scopes,enabled,expires_at,created_by
      ) VALUES(?,?,?,?,?,1,?,?)`,
          )
          .run(
            user.id,
            digestAiToken(token),
            hint,
            input.name,
            JSON.stringify(input.scopes),
            expiresAt,
            actorId(req),
          )
      ).lastInsertRowid,
    );
    await writeAudit(
      req,
      'ai_token.create',
      'ai_api_token',
      id,
      {
        name: input.name,
        user_id: user.id,
        username: user.username,
        scopes: input.scopes,
        expires_at: expiresAt,
      },
      201,
    );
  });
  return {
    token,
    item: {
      id,
      user_id: user.id,
      username: user.username,
      token_hint: hint,
      name: input.name,
      scopes: input.scopes,
      enabled: true,
      expires_at: expiresAt,
      created_at: new Date().toISOString(),
      last_used_at: null,
      last_used_ip: '',
      api_calls: 0,
      mcp_calls: 0,
    },
  };
}

async function deleteToken(req: FastifyRequest, current: Record<string, any>) {
  await withTransaction(async () => {
    await db.prepare('DELETE FROM ai_api_tokens WHERE id=?').run(current.id);
    await writeAudit(req, 'ai_token.delete', 'ai_api_token', current.id, {
      name: current.name,
      user_id: current.user_id,
      username: current.username,
    });
  });
}

export default async function aiTokenRoutes(app: FastifyInstance) {
  // Administrator-wide lifecycle management.
  app.get(
    '/api/ai/tokens',
    {
      preHandler: requireAdmin,
      config: TOKEN_READ_RATE_LIMIT,
    },
    async () => ({
      tokens: await listTokens(),
      available_scopes: AI_SCOPES,
      mode: 'admin',
    }),
  );

  app.post(
    '/api/ai/tokens',
    {
      preHandler: requireAdmin,
      config: TOKEN_WRITE_RATE_LIMIT,
    },
    async (req, reply) => {
      const body = AdminCreateBody.parse(req.body || {});
      const user = await getBoundUser(body.user_id);
      assertUserCanUseAi(user);
      return reply.code(201).send(
        await createToken(req, user, {
          name: body.name,
          scopes: body.scopes,
          expiresInDays: body.expires_in_days,
          maxTokens: 20,
        }),
      );
    },
  );

  app.patch(
    '/api/ai/tokens/:id',
    {
      preHandler: requireAdmin,
      config: TOKEN_WRITE_RATE_LIMIT,
    },
    async (req, reply) => {
      const { id } = IdParams.parse(req.params);
      const body = AdminPatchBody.parse(req.body || {});
      const current = await tokenForAdmin(id);
      if (!current) return reply.code(404).send({ error: 'AI Token 不存在' });
      const user: BoundUser = {
        id: Number(current.user_id),
        username: String(current.username),
        role: String(current.user_role),
        enabled: Number(current.user_enabled),
        ai_access_enabled: Number(current.user_ai_access_enabled),
        expire_at: current.user_expire_at,
      };
      if (body.enabled === true) {
        if (isMembershipExpired(current.expires_at)) {
          return reply.code(409).send({ error: 'AI Token 已过期，请重新生成' });
        }
        assertUserCanUseAi(user);
      }
      const columns: string[] = [];
      const values: Array<string | number> = [];
      if (body.name !== undefined) {
        columns.push('name=?');
        values.push(body.name);
      }
      if (body.scopes !== undefined) {
        columns.push('scopes=?');
        values.push(JSON.stringify(body.scopes));
      }
      if (body.enabled !== undefined) {
        columns.push('enabled=?');
        values.push(body.enabled ? 1 : 0);
      }
      if (body.expires_in_days !== undefined) {
        columns.push('expires_at=?');
        values.push(expiresIn(body.expires_in_days, user));
      }
      await withTransaction(async () => {
        await db
          .prepare(`UPDATE ai_api_tokens SET ${columns.join(',')} WHERE id=?`)
          .run(...values, id);
        await writeAudit(req, 'ai_token.update', 'ai_api_token', id, {
          name: current.name,
          user_id: current.user_id,
          username: current.username,
          before: {
            scopes: parseScopes(current.scopes),
            enabled: Boolean(current.enabled),
            expires_at: current.expires_at,
          },
          changes: body,
        });
      });
      return { item: (await listTokens('WHERE t.id=?', [id]))[0] };
    },
  );

  app.delete(
    '/api/ai/tokens/:id',
    {
      preHandler: requireAdmin,
      config: TOKEN_WRITE_RATE_LIMIT,
    },
    async (req, reply) => {
      const { id } = IdParams.parse(req.params);
      const current = await tokenForAdmin(id);
      if (!current) return reply.code(404).send({ error: 'AI Token 不存在' });
      await deleteToken(req, current);
      return { ok: true };
    },
  );

  // Self-service endpoints. Ownership is part of every SQL lookup.
  app.get(
    '/api/me/ai-tokens',
    {
      preHandler: requireAuth,
      config: TOKEN_READ_RATE_LIMIT,
    },
    async (req) => {
      const user = await assertSelfServiceUser(req);
      return {
        tokens: await listTokens('WHERE t.user_id=?', [user.id]),
        available_scopes: SELF_SERVICE_SCOPES,
        mode: 'self',
      };
    },
  );

  app.post(
    '/api/me/ai-tokens',
    {
      preHandler: requireAuth,
      config: TOKEN_WRITE_RATE_LIMIT,
    },
    async (req, reply) => {
      const user = await assertSelfServiceUser(req);
      const body = SelfCreateBody.parse(req.body || {});
      return reply.code(201).send(
        await createToken(req, user, {
          name: body.name,
          scopes: body.scopes,
          expiresInDays: body.expires_in_days,
          maxTokens: 5,
        }),
      );
    },
  );

  app.patch(
    '/api/me/ai-tokens/:id',
    {
      preHandler: requireAuth,
      config: TOKEN_WRITE_RATE_LIMIT,
    },
    async (req, reply) => {
      const user = await assertSelfServiceUser(req);
      const { id } = IdParams.parse(req.params);
      const body = SelfPatchBody.parse(req.body || {});
      const current = await tokenForOwner(id, user.id);
      if (!current) return reply.code(404).send({ error: 'AI Token 不存在' });
      if (body.enabled === true && isMembershipExpired(current.expires_at)) {
        return reply.code(409).send({ error: 'AI Token 已过期，请重新生成' });
      }
      const columns: string[] = [];
      const values: Array<string | number> = [];
      if (body.name !== undefined) {
        columns.push('name=?');
        values.push(body.name);
      }
      if (body.enabled !== undefined) {
        columns.push('enabled=?');
        values.push(body.enabled ? 1 : 0);
      }
      await withTransaction(async () => {
        await db
          .prepare(`UPDATE ai_api_tokens SET ${columns.join(',')} WHERE id=? AND user_id=?`)
          .run(...values, id, user.id);
        await writeAudit(req, 'ai_token.update', 'ai_api_token', id, {
          name: current.name,
          user_id: user.id,
          username: user.username,
          before: { enabled: Boolean(current.enabled) },
          changes: body,
        });
      });
      return { item: (await listTokens('WHERE t.id=? AND t.user_id=?', [id, user.id]))[0] };
    },
  );

  app.delete(
    '/api/me/ai-tokens/:id',
    {
      preHandler: requireAuth,
      config: TOKEN_WRITE_RATE_LIMIT,
    },
    async (req, reply) => {
      const user = await assertSelfServiceUser(req);
      const { id } = IdParams.parse(req.params);
      const current = await tokenForOwner(id, user.id);
      if (!current) return reply.code(404).send({ error: 'AI Token 不存在' });
      await deleteToken(req, current);
      return { ok: true };
    },
  );
}
