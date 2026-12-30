import type { FastifyInstance, FastifyRequest } from 'fastify';
import type { SQLInputValue } from 'node:sqlite';
import { z } from 'zod';
import { hashPassword, requireAdmin } from '../auth';
import { db } from '../db';
import { withTransaction, writeAudit } from '../lib/audit';
import { SRC_UNLIMITED, srcQuotaState } from '../lib/vendorScope';

const Role = z.enum(['admin', 'operator', 'viewer']);
// -1 = 全开（不限 SRC）；0 = 一个都看不到；N = 最多同时挑 N 个 SRC。
const SrcQuota = z.number().int().min(SRC_UNLIMITED).max(1000);
const SrcSwapLimit = z.number().int().min(0).max(1000);
const Plan = z.enum(['trial', 'member']);
const Username = z
  .string()
  .trim()
  .min(1, '用户名不能为空')
  .max(64)
  .regex(/^\S+$/, '用户名不能包含空白字符');
const ExpireAt = z.union([z.string().trim().datetime({ offset: true }), z.null()]);

const UserListQuery = z
  .object({
    page: z.coerce.number().int().min(1).default(1),
    size: z.coerce.number().int().min(1).max(100).default(20),
    q: z.string().trim().max(64).optional(),
    role: Role.optional(),
    plan: Plan.optional(),
    enabled: z
      .enum(['0', '1', 'true', 'false'])
      .transform((value) => (value === '1' || value === 'true' ? 1 : 0))
      .optional(),
  })
  .strict();

const AuditListQuery = z
  .object({
    page: z.coerce.number().int().min(1).default(1),
    size: z.coerce.number().int().min(1).max(100).default(20),
    action: z.string().trim().min(1).max(100).optional(),
  })
  .strict();

const CreateUserBody = z
  .object({
    username: Username,
    password: z.string().min(12).max(256),
    role: Role,
    plan: Plan,
    expire_at: ExpireAt,
    ai_access_enabled: z.boolean().default(false),
    src_quota: SrcQuota.default(2),
    src_swap_limit: SrcSwapLimit.default(3),
  })
  .strict();

const PatchUserBody = z
  .object({
    role: Role.optional(),
    plan: Plan.optional(),
    expire_at: ExpireAt.optional(),
    enabled: z.boolean().optional(),
    ai_access_enabled: z.boolean().optional(),
    src_quota: SrcQuota.optional(),
    src_swap_limit: SrcSwapLimit.optional(),
    // 把「已用替换次数」清零，等于再给对方一轮机会。
    src_swap_reset: z.boolean().optional(),
    // 管理员代选：直接指定这个账号能看哪几个 SRC，不消耗对方的替换次数。
    src_vendor_ids: z.array(z.number().int().positive()).max(1000).optional(),
  })
  .strict()
  .refine((body) => Object.keys(body).length > 0, {
    message: '至少提供一个修改字段',
  });

const ResetPasswordBody = z
  .object({
    password: z.string().min(12).max(256),
  })
  .strict();

const IdParams = z.object({ id: z.coerce.number().int().positive() });

interface UserRow {
  id: number;
  username: string;
  role: string;
  plan: string;
  expire_at: string | null;
  enabled: number;
  ai_access_enabled: number;
  created_at: string;
  src_quota: number;
  src_swap_limit: number;
  src_swap_used: number;
}

const USER_COLUMNS = `id,username,role,plan,expire_at,enabled,ai_access_enabled,created_at,
  src_quota,src_swap_limit,src_swap_used`;

/**
 * 把用户挑的 SRC 裁到额度以内，返回删掉的个数。
 *
 * 管理员把额度从 3 调到 2 时，user_vendors 里那 3 条不会自己消失 —— 不裁的话
 * 「我的 SRC」显示 3 个、实际能看 2 个，对不上。按 picked_at 倒序删，先挑的留下。
 */
async function trimPickedVendors(userId: number, quota: number): Promise<number> {
  if (quota === SRC_UNLIMITED) return 0;
  return Number(
    (
      await db
        .prepare(
          `DELETE FROM user_vendors WHERE user_id=? AND vendor_id IN (
      SELECT vendor_id FROM user_vendors WHERE user_id=?
      ORDER BY picked_at DESC,vendor_id DESC LIMIT ALL OFFSET ?
    )`,
        )
        .run(userId, userId, Math.max(0, quota))
    ).changes,
  );
}

function parseDetail(value: unknown): unknown {
  if (typeof value !== 'string' || !value) return null;
  try {
    return JSON.parse(value);
  } catch {
    return null;
  }
}

function apiTimestamp(value: string): string {
  return /^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$/.test(value)
    ? `${value.replace(' ', 'T')}Z`
    : value;
}

async function publicUser(row: UserRow) {
  return {
    ...row,
    enabled: Boolean(row.enabled),
    ai_access_enabled: Boolean(row.ai_access_enabled),
    created_at: apiTimestamp(row.created_at),
    src: await srcQuotaState(row),
  };
}

async function getUser(id: number): Promise<UserRow | undefined> {
  return (await db.prepare(`SELECT ${USER_COLUMNS} FROM users WHERE id=?`).get(id)) as
    | UserRow
    | undefined;
}

async function enabledAdminCount(): Promise<number> {
  const row = (await db
    .prepare("SELECT COUNT(*) AS count FROM users WHERE role='admin' AND enabled=1")
    .get()) as { count: number };
  return Number(row.count);
}

async function wouldRemoveLastEnabledAdmin(
  current: UserRow,
  next: { role?: string; enabled?: boolean },
): Promise<boolean> {
  if (current.role !== 'admin' || !current.enabled) return false;
  const losesAdmin = next.role !== undefined && next.role !== 'admin';
  const becomesDisabled = next.enabled === false;
  return (losesAdmin || becomesDisabled) && (await enabledAdminCount()) <= 1;
}

function actorId(req: FastifyRequest): number {
  return (req as FastifyRequest & { user: { uid: number } }).user.uid;
}

function escapeLike(value: string): string {
  return value.replace(/[\\%_]/g, '\\$&');
}

export default async function userRoutes(app: FastifyInstance) {
  app.get('/api/users', { preHandler: requireAdmin }, async (req) => {
    const query = UserListQuery.parse(req.query || {});
    const where: string[] = [];
    const params: SQLInputValue[] = [];
    if (query.q) {
      where.push("username LIKE ? ESCAPE '\\'");
      params.push(`%${escapeLike(query.q)}%`);
    }
    if (query.role) {
      where.push('role=?');
      params.push(query.role);
    }
    if (query.plan) {
      where.push('plan=?');
      params.push(query.plan);
    }
    if (query.enabled !== undefined) {
      where.push('enabled=?');
      params.push(query.enabled);
    }
    const clause = where.length ? ` WHERE ${where.join(' AND ')}` : '';
    const totalRow = (await db
      .prepare(`SELECT COUNT(*) AS count FROM users${clause}`)
      .get(...params)) as {
      count: number;
    };
    const offset = (query.page - 1) * query.size;
    const rows = (await db
      .prepare(
        `SELECT ${USER_COLUMNS}
      FROM users${clause} ORDER BY id DESC LIMIT ? OFFSET ?`,
      )
      .all(...params, query.size, offset)) as unknown as UserRow[];
    return {
      items: await Promise.all(rows.map(publicUser)),
      total: Number(totalRow.count),
      page: query.page,
      size: query.size,
    } satisfies {
      items: Awaited<ReturnType<typeof publicUser>>[];
      total: number;
      page: number;
      size: number;
    };
  });

  // Keep this route before /:id so "audit" is never parsed as a numeric user id.
  app.get('/api/users/audit', { preHandler: requireAdmin }, async (req) => {
    const query = AuditListQuery.parse(req.query || {});
    const where = query.action ? ' WHERE action=?' : '';
    const params: SQLInputValue[] = query.action ? [query.action] : [];
    const totalRow = (await db
      .prepare(`SELECT COUNT(*) AS count FROM audit_logs${where}`)
      .get(...params)) as { count: number };
    const offset = (query.page - 1) * query.size;
    const rows = (await db
      .prepare(
        `SELECT id,actor_user_id,actor_username,action,target_type,
      target_id,detail,method,path,status_code,ip,created_at
      FROM audit_logs${where} ORDER BY id DESC LIMIT ? OFFSET ?`,
      )
      .all(...params, query.size, offset)) as unknown as Array<Record<string, unknown>>;
    return {
      items: rows.map((row) => ({
        ...row,
        detail: parseDetail(row.detail),
        created_at:
          typeof row.created_at === 'string' ? apiTimestamp(row.created_at) : row.created_at,
      })),
      total: Number(totalRow.count),
      page: query.page,
      size: query.size,
    };
  });

  app.post('/api/users', { preHandler: requireAdmin }, async (req, reply) => {
    const body = CreateUserBody.parse(req.body || {});
    const passwordHash = await hashPassword(body.password);
    const duplicate = await db
      .prepare('SELECT id FROM users WHERE username=? COLLATE NOCASE')
      .get(body.username);
    if (duplicate) return reply.code(409).send({ error: '用户名已存在' });

    let id = 0;
    try {
      await withTransaction(async () => {
        id = Number(
          (
            await db
              .prepare(
                `INSERT INTO users(
          username,password_hash,role,plan,expire_at,enabled,ai_access_enabled,
          src_quota,src_swap_limit
        ) VALUES(?,?,?,?,?,1,?,?,?)`,
              )
              .run(
                body.username,
                passwordHash,
                body.role,
                body.plan,
                body.expire_at,
                body.ai_access_enabled ? 1 : 0,
                body.src_quota,
                body.src_swap_limit,
              )
          ).lastInsertRowid,
        );
        await writeAudit(
          req,
          'user.create',
          'user',
          id,
          {
            username: body.username,
            role: body.role,
            plan: body.plan,
            expire_at: body.expire_at,
            enabled: true,
            ai_access_enabled: body.ai_access_enabled,
            src_quota: body.src_quota,
            src_swap_limit: body.src_swap_limit,
          },
          201,
        );
      });
    } catch (error) {
      if (
        error instanceof Error &&
        /UNIQUE constraint failed: users\.username/i.test(error.message)
      ) {
        return reply.code(409).send({ error: '用户名已存在' });
      }
      throw error;
    }
    const user = await getUser(id);
    return reply.code(201).send({ user: await publicUser(user!) });
  });

  app.patch('/api/users/:id', { preHandler: requireAdmin }, async (req, reply) => {
    const { id } = IdParams.parse(req.params);
    const body = PatchUserBody.parse(req.body || {});
    const current = await getUser(id);
    if (!current) return reply.code(404).send({ error: '用户不存在' });
    if (id === actorId(req) && body.enabled === false) {
      return reply.code(409).send({ error: '不能停用当前登录账号' });
    }
    if (await wouldRemoveLastEnabledAdmin(current, body)) {
      return reply.code(409).send({ error: '必须保留至少一个启用的管理员' });
    }

    const columns: string[] = [];
    const values: SQLInputValue[] = [];
    if (body.role !== undefined) {
      columns.push('role=?');
      values.push(body.role);
    }
    if (body.plan !== undefined) {
      columns.push('plan=?');
      values.push(body.plan);
    }
    if (body.expire_at !== undefined) {
      columns.push('expire_at=?');
      values.push(body.expire_at);
    }
    if (body.enabled !== undefined) {
      columns.push('enabled=?');
      values.push(body.enabled ? 1 : 0);
    }
    if (body.ai_access_enabled !== undefined) {
      columns.push('ai_access_enabled=?');
      values.push(body.ai_access_enabled ? 1 : 0);
    }
    if (body.src_quota !== undefined) {
      columns.push('src_quota=?');
      values.push(body.src_quota);
    }
    if (body.src_swap_limit !== undefined) {
      columns.push('src_swap_limit=?');
      values.push(body.src_swap_limit);
    }
    if (body.src_swap_reset) {
      columns.push('src_swap_used=?');
      values.push(0);
    }

    const nextQuota = body.src_quota ?? current.src_quota;
    if (body.src_vendor_ids !== undefined) {
      const wanted = [...new Set(body.src_vendor_ids)];
      if (nextQuota !== SRC_UNLIMITED && wanted.length > nextQuota) {
        return reply
          .code(400)
          .send({ error: `最多只能选 ${nextQuota} 个 SRC，收到 ${wanted.length} 个` });
      }
      const known = wanted.length
        ? (
            (await db
              .prepare(`SELECT id FROM vendors WHERE id IN (${wanted.map(() => '?').join(',')})`)
              .all(...wanted)) as Array<{ id: number }>
          ).map((row) => row.id)
        : [];
      if (known.length !== wanted.length) {
        return reply.code(400).send({ error: '存在不存在的厂商 id' });
      }
    }

    const nextRole = body.role ?? current.role;
    const nextAiAccess = body.ai_access_enabled ?? Boolean(current.ai_access_enabled);
    const revokeAiTokens = body.enabled === false || (nextRole !== 'admin' && !nextAiAccess);

    let trimmed = 0;
    await withTransaction(async () => {
      // columns 可能为空（只传了 src_vendor_ids 时），空的 SET 是语法错误。
      if (columns.length) {
        await db.prepare(`UPDATE users SET ${columns.join(',')} WHERE id=?`).run(...values, id);
      }
      if (body.src_vendor_ids !== undefined) {
        await db.prepare('DELETE FROM user_vendors WHERE user_id=?').run(id);
        const pick = db.prepare('INSERT INTO user_vendors(user_id,vendor_id) VALUES(?,?)');
        for (const vendorId of new Set(body.src_vendor_ids)) await pick.run(id, vendorId);
      } else if (body.src_quota !== undefined) {
        // 额度调小时把超出的那几个挑选删掉，否则「我的 SRC」和实际可见范围会对不上。
        trimmed = await trimPickedVendors(id, nextQuota);
      }
      if (revokeAiTokens) {
        await db.prepare('UPDATE ai_api_tokens SET enabled=0 WHERE user_id=?').run(id);
      }
      await writeAudit(req, 'user.update', 'user', id, {
        username: current.username,
        before: {
          role: current.role,
          plan: current.plan,
          expire_at: current.expire_at,
          enabled: Boolean(current.enabled),
          ai_access_enabled: Boolean(current.ai_access_enabled),
          src_quota: current.src_quota,
          src_swap_limit: current.src_swap_limit,
          src_swap_used: current.src_swap_used,
        },
        changes: body,
        ...(trimmed ? { src_trimmed: trimmed } : {}),
      });
    });
    return { user: await publicUser((await getUser(id))!) };
  });

  app.post('/api/users/:id/password', { preHandler: requireAdmin }, async (req, reply) => {
    const { id } = IdParams.parse(req.params);
    const body = ResetPasswordBody.parse(req.body || {});
    const current = await getUser(id);
    if (!current) return reply.code(404).send({ error: '用户不存在' });
    const passwordHash = await hashPassword(body.password);
    await withTransaction(async () => {
      await db.prepare('UPDATE users SET password_hash=? WHERE id=?').run(passwordHash, id);
      await writeAudit(req, 'user.password.reset', 'user', id, { username: current.username });
    });
    return { ok: true };
  });

  app.delete('/api/users/:id', { preHandler: requireAdmin }, async (req, reply) => {
    const { id } = IdParams.parse(req.params);
    const current = await getUser(id);
    if (!current) return reply.code(404).send({ error: '用户不存在' });
    if (id === actorId(req)) {
      return reply.code(409).send({ error: '不能删除当前登录账号' });
    }
    if (current.role === 'admin' && current.enabled && (await enabledAdminCount()) <= 1) {
      return reply.code(409).send({ error: '必须保留至少一个启用的管理员' });
    }
    await withTransaction(async () => {
      await db.prepare('DELETE FROM users WHERE id=?').run(id);
      await writeAudit(req, 'user.delete', 'user', id, {
        username: current.username,
        role: current.role,
        plan: current.plan,
        enabled: Boolean(current.enabled),
      });
    });
    return { ok: true };
  });
}
