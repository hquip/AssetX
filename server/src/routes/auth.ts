import type { FastifyInstance } from 'fastify';
import { z } from 'zod';
import { db } from '../db';
import {
  DUMMY_PASSWORD_HASH,
  verifyPassword,
  hashPassword,
  signToken,
  requireAuth,
  isMembershipExpired,
} from '../auth';
import { config } from '../config';
import { withTransaction, writeAudit } from '../lib/audit';
import { srcQuotaState } from '../lib/vendorScope';

const LoginBody = z
  .object({
    username: z.string().trim().min(1).max(64),
    password: z.string().min(1).max(256),
  })
  .strict();

const PasswordBody = z
  .object({
    old_password: z.string().min(1).max(256),
    new_password: z.string().min(12).max(256),
  })
  .strict()
  .refine((body) => body.old_password !== body.new_password, {
    path: ['new_password'],
    message: '新密码不能与原密码相同',
  });

export default async function authRoutes(app: FastifyInstance) {
  app.post(
    '/api/auth/login',
    {
      config: {
        rateLimit: {
          max: config.loginRateLimitMax,
          timeWindow: config.loginRateLimitWindow,
        },
      },
    },
    async (req, reply) => {
      const b = LoginBody.parse(req.body);
      const u: any = await db.prepare('SELECT * FROM users WHERE username=?').get(b.username);
      const passwordOk = await verifyPassword(b.password, u?.password_hash || DUMMY_PASSWORD_HASH);
      if (!u || !passwordOk) {
        return reply.code(401).send({ error: '账号或密码错误' });
      }
      if (!u.enabled) {
        return reply.code(403).send({ error: '账号已停用' });
      }
      if (isMembershipExpired(u.expire_at)) {
        return reply.code(403).send({ error: '会员已过期', expire_at: u.expire_at });
      }
      const token = signToken({ uid: u.id, username: u.username, role: u.role }, u.password_hash);
      return {
        token,
        user: {
          id: u.id,
          username: u.username,
          role: u.role,
          plan: u.plan,
          expire_at: u.expire_at,
          enabled: Boolean(u.enabled),
          ai_access_enabled: Boolean(u.ai_access_enabled),
          src: await srcQuotaState(u),
        },
      };
    },
  );

  app.get('/api/auth/me', { preHandler: requireAuth }, async (req) => {
    const uid = (req as any).user.uid;
    const u = (await db
      .prepare(
        `SELECT id,username,role,plan,expire_at,enabled,ai_access_enabled,created_at,
      src_quota,src_swap_limit,src_swap_used FROM users WHERE id=?`,
      )
      .get(uid)) as any;
    return {
      user: {
        ...u,
        enabled: Boolean(u.enabled),
        ai_access_enabled: Boolean(u.ai_access_enabled),
        src: await srcQuotaState(u),
      },
    };
  });

  app.post('/api/auth/password', { preHandler: requireAuth }, async (req, reply) => {
    const b = PasswordBody.parse(req.body);
    const uid = (req as any).user.uid;
    const u: any = await db.prepare('SELECT * FROM users WHERE id=?').get(uid);
    if (!u || !(await verifyPassword(b.old_password, u.password_hash))) {
      return reply.code(400).send({ error: '原密码错误' });
    }
    const passwordHash = await hashPassword(b.new_password);
    await withTransaction(async () => {
      await db.prepare('UPDATE users SET password_hash=? WHERE id=?').run(passwordHash, uid);
      await writeAudit(req, 'user.password.change', 'user', uid, { username: u.username });
    });
    const token = signToken({ uid: u.id, username: u.username, role: u.role }, passwordHash);
    return { ok: true, token };
  });
}
