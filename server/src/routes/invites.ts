import crypto from 'node:crypto';
import type { FastifyInstance } from 'fastify';
import type { SQLInputValue } from 'node:sqlite';
import { z } from 'zod';
import { config } from '../config';
import { db } from '../db';
import { hashPassword, requireAdmin, signToken } from '../auth';
import { withTransaction, writeAudit } from '../lib/audit';
import { srcQuotaState } from '../lib/vendorScope';

const InviteRole = z.enum(['operator', 'viewer']);
const InvitePlan = z.enum(['trial', 'member']);
// -1 = 全开（不限 SRC）；N = 用这个码注册的账号最多同时挑 N 个 SRC。
const SrcQuota = z.number().int().min(-1).max(1000);
const SrcSwapLimit = z.number().int().min(0).max(1000);
const Username = z
  .string()
  .trim()
  .min(1, '用户名不能为空')
  .max(64)
  .regex(/^\S+$/, '用户名不能包含空白字符');
const ExpireAt = z.union([z.string().trim().datetime({ offset: true }), z.null()]);

const RegisterBody = z
  .object({
    username: Username,
    password: z.string().min(12).max(256),
    invite_code: z.string().trim().min(16).max(256),
  })
  .strict();

const InviteCreateBody = z
  .object({
    name: z.string().trim().max(100).optional(),
    role: InviteRole.default('viewer'),
    plan: InvitePlan.default('trial'),
    account_days: z.number().int().min(1).max(3650).nullable().optional(),
    max_uses: z.number().int().min(1).max(1000).default(1),
    ai_access_enabled: z.boolean().default(false),
    src_quota: SrcQuota.default(2),
    src_swap_limit: SrcSwapLimit.default(3),
    expires_at: ExpireAt.optional(),
  })
  .strict();

const InvitePatchBody = z
  .object({
    name: z.string().trim().max(100).optional(),
    enabled: z.boolean().optional(),
    max_uses: z.number().int().min(1).max(1000).optional(),
    ai_access_enabled: z.boolean().optional(),
    // 改邀请码的 SRC 额度只影响之后用它注册的账号；已注册的要单独在用户管理里调
    // （apply_existing_users 只管 AI 授权，见下面的 refine）。
    src_quota: SrcQuota.optional(),
    src_swap_limit: SrcSwapLimit.optional(),
    apply_existing_users: z.boolean().optional(),
    expires_at: ExpireAt.optional(),
  })
  .strict()
  .refine((body) => Object.keys(body).length > 0, {
    message: '至少提供一个修改字段',
  })
  .refine((body) => !body.apply_existing_users || body.ai_access_enabled !== undefined, {
    path: ['apply_existing_users'],
    message: '批量更新用户时必须提供 AI 授权状态',
  });

const InviteListQuery = z
  .object({
    page: z.coerce.number().int().min(1).default(1),
    size: z.coerce.number().int().min(1).max(100).default(20),
    q: z.string().trim().max(100).optional(),
  })
  .strict();

const IdParams = z.object({ id: z.coerce.number().int().positive() });

interface InviteRow {
  id: number;
  code_hash: string;
  code_hint: string;
  name: string;
  role: 'operator' | 'viewer';
  plan: 'trial' | 'member';
  account_days: number | null;
  max_uses: number;
  used_count: number;
  enabled: number;
  ai_access_enabled: number;
  src_quota: number;
  src_swap_limit: number;
  expires_at: string | null;
  created_by: number | null;
  created_at: string;
  last_used_at: string | null;
}

class InviteUnavailableError extends Error {}

function apiTimestamp(value: string | null): string | null {
  if (!value) return null;
  return /^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$/.test(value)
    ? `${value.replace(' ', 'T')}Z`
    : value;
}

function inviteHash(code: string): string {
  return crypto.createHash('sha256').update(code).digest('hex');
}

function inviteStatus(
  row: InviteRow,
  now = Date.now(),
): 'active' | 'disabled' | 'expired' | 'exhausted' {
  if (!row.enabled) return 'disabled';
  if (row.expires_at && Date.parse(row.expires_at) <= now) return 'expired';
  if (row.used_count >= row.max_uses) return 'exhausted';
  return 'active';
}

function publicInvite(row: InviteRow) {
  const { code_hash: _codeHash, ...safe } = row;
  return {
    ...safe,
    enabled: Boolean(row.enabled),
    ai_access_enabled: Boolean(row.ai_access_enabled),
    remaining_uses: Math.max(0, row.max_uses - row.used_count),
    status: inviteStatus(row),
    created_at: apiTimestamp(row.created_at),
    expires_at: apiTimestamp(row.expires_at),
    last_used_at: apiTimestamp(row.last_used_at),
  };
}

async function getInvite(id: number): Promise<InviteRow | undefined> {
  return (await db.prepare('SELECT * FROM invite_codes WHERE id=?').get(id)) as
    | InviteRow
    | undefined;
}

async function getUsableInvite(codeHash: string): Promise<InviteRow | undefined> {
  const row = (await db.prepare('SELECT * FROM invite_codes WHERE code_hash=?').get(codeHash)) as
    | InviteRow
    | undefined;
  return row && inviteStatus(row) === 'active' ? row : undefined;
}

function accountExpiry(days: number | null, now: Date): string | null {
  if (!days) return null;
  return new Date(now.getTime() + days * 86_400_000).toISOString();
}

function isDuplicateUsernameError(error: unknown): boolean {
  return error instanceof Error && /UNIQUE constraint failed: users\.username/i.test(error.message);
}

export default async function inviteRoutes(app: FastifyInstance) {
  app.post(
    '/api/auth/register',
    {
      config: {
        rateLimit: {
          max: config.loginRateLimitMax,
          timeWindow: config.loginRateLimitWindow,
        },
      },
    },
    async (req, reply) => {
      const body = RegisterBody.parse(req.body || {});
      const codeHash = inviteHash(body.invite_code);
      if (!(await getUsableInvite(codeHash))) {
        return reply.code(400).send({ error: '邀请码无效或不可用' });
      }
      const duplicate = await db
        .prepare('SELECT id FROM users WHERE username=? COLLATE NOCASE')
        .get(body.username);
      if (duplicate) return reply.code(409).send({ error: '用户名已存在' });

      const passwordHash = await hashPassword(body.password);
      const now = new Date();
      const nowISO = now.toISOString();
      let userId = 0;
      let registeredInvite: InviteRow | undefined;
      try {
        await withTransaction(async () => {
          const invite = await getUsableInvite(codeHash);
          if (!invite) throw new InviteUnavailableError('invite unavailable');
          const duplicateInTransaction = await db
            .prepare('SELECT id FROM users WHERE username=? COLLATE NOCASE')
            .get(body.username);
          if (duplicateInTransaction) throw new Error('duplicate registration username');
          const consumed = await db
            .prepare(
              `UPDATE invite_codes
          SET used_count=used_count+1,last_used_at=?
          WHERE id=? AND enabled=1 AND used_count<max_uses
            AND (expires_at IS NULL OR expires_at>?)`,
            )
            .run(nowISO, invite.id, nowISO);
          if (consumed.changes !== 1) throw new InviteUnavailableError('invite unavailable');
          const days = invite.account_days ?? (invite.plan === 'trial' ? 7 : null);
          const expireAt = accountExpiry(days, now);
          userId = Number(
            (
              await db
                .prepare(
                  `INSERT INTO users(
          username,password_hash,role,plan,expire_at,invite_id,enabled,ai_access_enabled,
          src_quota,src_swap_limit
        ) VALUES(?,?,?,?,?,?,1,?,?,?)`,
                )
                .run(
                  body.username,
                  passwordHash,
                  invite.role,
                  invite.plan,
                  expireAt,
                  invite.id,
                  invite.ai_access_enabled,
                  // SRC 额度跟着邀请码走：管理员发码时决定这批人能看几个 SRC。
                  invite.src_quota,
                  invite.src_swap_limit,
                )
            ).lastInsertRowid,
          );
          await writeAudit(
            req,
            'invite.redeem',
            'invite',
            invite.id,
            {
              user_id: userId,
              username: body.username,
              role: invite.role,
              plan: invite.plan,
              expire_at: expireAt,
              ai_access_enabled: Boolean(invite.ai_access_enabled),
              src_quota: invite.src_quota,
              src_swap_limit: invite.src_swap_limit,
            },
            201,
          );
          registeredInvite = invite;
        });
      } catch (error) {
        if (error instanceof InviteUnavailableError) {
          return reply.code(400).send({ error: '邀请码无效或不可用' });
        }
        if (
          isDuplicateUsernameError(error) ||
          (error instanceof Error && error.message === 'duplicate registration username')
        ) {
          return reply.code(409).send({ error: '用户名已存在' });
        }
        throw error;
      }

      const invite = registeredInvite!;
      const user: any = await db
        .prepare(
          `SELECT id,username,role,plan,expire_at,enabled,ai_access_enabled,created_at,
      src_quota,src_swap_limit,src_swap_used FROM users WHERE id=?`,
        )
        .get(userId);
      const token = signToken(
        { uid: user.id, username: user.username, role: user.role },
        passwordHash,
      );
      return reply.code(201).send({
        token,
        user: {
          ...user,
          enabled: Boolean(user.enabled),
          ai_access_enabled: Boolean(user.ai_access_enabled),
          created_at: apiTimestamp(user.created_at),
          src: await srcQuotaState(user),
        },
        invite: { id: invite.id, name: invite.name, code_hint: invite.code_hint },
      });
    },
  );

  app.get('/api/invites', { preHandler: requireAdmin }, async (req) => {
    const query = InviteListQuery.parse(req.query || {});
    const params: SQLInputValue[] = [];
    let where = '';
    if (query.q) {
      where = " WHERE name LIKE ? ESCAPE '\\' OR code_hint LIKE ? ESCAPE '\\'";
      const escaped = query.q.replace(/[\\%_]/g, '\\$&');
      params.push(`%${escaped}%`, `%${escaped}%`);
    }
    const total = Number(
      (
        (await db.prepare(`SELECT COUNT(*) AS count FROM invite_codes${where}`).get(...params)) as {
          count: number;
        }
      ).count,
    );
    const offset = (query.page - 1) * query.size;
    const rows = (await db
      .prepare(
        `SELECT * FROM invite_codes${where}
      ORDER BY id DESC LIMIT ? OFFSET ?`,
      )
      .all(...params, query.size, offset)) as unknown as InviteRow[];
    return { items: rows.map(publicInvite), total, page: query.page, size: query.size };
  });

  app.post('/api/invites', { preHandler: requireAdmin }, async (req, reply) => {
    const body = InviteCreateBody.parse(req.body || {});
    const code = `xinv_${crypto.randomBytes(18).toString('base64url')}`;
    const codeHash = inviteHash(code);
    const codeHint = `${code.slice(0, 9)}...${code.slice(-4)}`;
    const accountDays = body.account_days ?? (body.plan === 'trial' ? 7 : null);
    const expiresAt =
      body.expires_at === undefined
        ? new Date(Date.now() + 7 * 86_400_000).toISOString()
        : body.expires_at;
    const actorId = (req as any).user.uid as number;
    let id = 0;
    await withTransaction(async () => {
      id = Number(
        (
          await db
            .prepare(
              `INSERT INTO invite_codes(
        code_hash,code_hint,name,role,plan,account_days,max_uses,enabled,ai_access_enabled,
        src_quota,src_swap_limit,expires_at,created_by
      ) VALUES(?,?,?,?,?,?,?,1,?,?,?,?,?)`,
            )
            .run(
              codeHash,
              codeHint,
              body.name || '',
              body.role,
              body.plan,
              accountDays,
              body.max_uses,
              body.ai_access_enabled ? 1 : 0,
              body.src_quota,
              body.src_swap_limit,
              expiresAt,
              actorId,
            )
        ).lastInsertRowid,
      );
      await writeAudit(
        req,
        'invite.create',
        'invite',
        id,
        {
          code_hint: codeHint,
          name: body.name || '',
          role: body.role,
          plan: body.plan,
          account_days: accountDays,
          max_uses: body.max_uses,
          ai_access_enabled: body.ai_access_enabled,
          src_quota: body.src_quota,
          src_swap_limit: body.src_swap_limit,
          expires_at: expiresAt,
        },
        201,
      );
    });
    return reply.code(201).send({ code, invite: publicInvite((await getInvite(id))!) });
  });

  app.patch('/api/invites/:id', { preHandler: requireAdmin }, async (req, reply) => {
    const { id } = IdParams.parse(req.params);
    const body = InvitePatchBody.parse(req.body || {});
    const current = await getInvite(id);
    if (!current) return reply.code(404).send({ error: '邀请码不存在' });
    if (body.max_uses !== undefined && body.max_uses < current.used_count) {
      return reply.code(409).send({ error: '最大使用次数不能小于已使用次数' });
    }
    const columns: string[] = [];
    const values: SQLInputValue[] = [];
    if (body.name !== undefined) {
      columns.push('name=?');
      values.push(body.name);
    }
    if (body.enabled !== undefined) {
      columns.push('enabled=?');
      values.push(body.enabled ? 1 : 0);
    }
    if (body.max_uses !== undefined) {
      columns.push('max_uses=?');
      values.push(body.max_uses);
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
    if (body.expires_at !== undefined) {
      columns.push('expires_at=?');
      values.push(body.expires_at);
    }
    let affectedUsers = 0;
    await withTransaction(async () => {
      // 只传 apply_existing_users 时 columns 可能为空，空的 SET 是语法错误。
      if (columns.length) {
        await db
          .prepare(`UPDATE invite_codes SET ${columns.join(',')} WHERE id=?`)
          .run(...values, id);
      }
      if (body.ai_access_enabled !== undefined && body.apply_existing_users) {
        affectedUsers = Number(
          (
            await db
              .prepare('UPDATE users SET ai_access_enabled=? WHERE invite_id=?')
              .run(body.ai_access_enabled ? 1 : 0, id)
          ).changes,
        );
        if (!body.ai_access_enabled) {
          await db
            .prepare(
              `UPDATE ai_api_tokens SET enabled=0
            WHERE user_id IN (SELECT id FROM users WHERE invite_id=?)`,
            )
            .run(id);
        }
      }
      await writeAudit(req, 'invite.update', 'invite', id, {
        code_hint: current.code_hint,
        before: publicInvite(current),
        changes: body,
        affected_users: affectedUsers,
      });
    });
    return { invite: publicInvite((await getInvite(id))!), affected_users: affectedUsers };
  });

  app.delete('/api/invites/:id', { preHandler: requireAdmin }, async (req, reply) => {
    const { id } = IdParams.parse(req.params);
    const current = await getInvite(id);
    if (!current) return reply.code(404).send({ error: '邀请码不存在' });
    if (current.used_count > 0) {
      return reply.code(409).send({ error: '已使用的邀请码只能停用，不能删除' });
    }
    await withTransaction(async () => {
      await db.prepare('DELETE FROM invite_codes WHERE id=?').run(id);
      await writeAudit(req, 'invite.delete', 'invite', id, {
        code_hint: current.code_hint,
        name: current.name,
      });
    });
    return { ok: true };
  });
}
