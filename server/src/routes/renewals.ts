import { createHash, randomBytes } from 'node:crypto';
import type { FastifyInstance } from 'fastify';
import { z } from 'zod';
import { DUMMY_PASSWORD_HASH, requireAdmin, verifyPassword } from '../auth';
import { config } from '../config';
import { db as store } from '../db';
import type { PgDatabase } from '../db-pg';
import { writeAudit } from '../lib/audit';

const day = 86_400_000;
const linkDays = 7;
const UserId = z.object({ id: z.coerce.number().int().positive().safe() });
const IssueBody = z.object({ days: z.number().int().min(1).max(3650) }).strict();
const ShareIssueBody = IssueBody.extend({ max_uses: z.number().int().min(1).max(1000) });
const BoundToken = z.string().regex(/^xrenew_[A-Za-z0-9_-]{43}$/);
const SharedToken = z.string().regex(/^xrenew_share_[A-Za-z0-9_-]{43}$/);
const TokenBody = z.object({ token: z.union([BoundToken, SharedToken]) }).strict();
const RedeemBody = z.union([
  z.object({ token: BoundToken }).strict(),
  z.object({ token: SharedToken, username: z.string().trim().min(1).max(64), password: z.string().min(1).max(256) }).strict(),
]);
const unavailable = { error: '续费链接无效、已过期或已撤销' };
const exhausted = { error: '此共享续费链接的名额已用完' };

interface Renewal {
  user_id: number;
  days: number;
  expires_at: string;
  redeemed_expire_at: string | null;
}

interface Account {
  id: number;
  username: string;
  role: string;
  enabled: number;
  expire_at: string | null;
}

interface SharedRenewal {
  id: number;
  days: number;
  max_uses: number;
  used_count: number;
  expires_at: string;
}

function hashToken(token: string): string {
  return createHash('sha256').update(token).digest('hex');
}

function canRenew(account: Account | undefined): account is Account & { expire_at: string } {
  return Boolean(account?.enabled && account.role !== 'admin' && account.expire_at && Number.isFinite(Date.parse(account.expire_at)));
}

function renewedExpiry(expireAt: string, days: number, now: number): string {
  return new Date(Math.max(Date.parse(expireAt), now) + days * day).toISOString();
}

export default async function renewalRoutes(app: FastifyInstance) {
  // The legacy SQLite implementation does not support PostgreSQL row locks.
  if (!('transaction' in store)) return;
  const db = store as Pick<PgDatabase, 'exec' | 'prepare' | 'transaction'>;
  async function lockAccount(id: number): Promise<(Account & { password_hash: string }) | undefined> {
    return db.prepare('SELECT id,username,role,enabled,expire_at,password_hash FROM users WHERE id=? FOR UPDATE').get(id);
  }

  await db.exec(`CREATE TABLE IF NOT EXISTS membership_renewal_links (
    user_id BIGINT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    token_hash TEXT NOT NULL UNIQUE,
    days INTEGER NOT NULL CHECK (days BETWEEN 1 AND 3650),
    expires_at TEXT NOT NULL,
    redeemed_expire_at TEXT
  );
  CREATE TABLE IF NOT EXISTS membership_shared_renewal_links (
    id BIGSERIAL PRIMARY KEY,
    token_hash TEXT NOT NULL UNIQUE,
    days INTEGER NOT NULL CHECK (days BETWEEN 1 AND 3650),
    max_uses INTEGER NOT NULL CHECK (max_uses BETWEEN 1 AND 1000),
    used_count INTEGER NOT NULL DEFAULT 0 CHECK (used_count BETWEEN 0 AND max_uses),
    expires_at TEXT NOT NULL
  );
  CREATE TABLE IF NOT EXISTS membership_shared_renewal_uses (
    link_id BIGINT NOT NULL REFERENCES membership_shared_renewal_links(id) ON DELETE CASCADE,
    user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    renewed_expire_at TEXT NOT NULL,
    PRIMARY KEY (link_id, user_id)
  );
  CREATE INDEX IF NOT EXISTS membership_shared_renewal_uses_user_idx ON membership_shared_renewal_uses(user_id)`);

  const adminOptions = { preHandler: requireAdmin };
  app.get('/api/renewal-links/shared', adminOptions, async (_req, reply) => {
    reply.header('Cache-Control', 'no-store');
    const items = await db.prepare(`SELECT id,days,max_uses,used_count,expires_at
      FROM membership_shared_renewal_links ORDER BY id DESC LIMIT 20`).all();
    return { items };
  });

  app.post('/api/renewal-links/shared', adminOptions, async (req, reply) => {
    reply.header('Cache-Control', 'no-store');
    const { days, max_uses } = ShareIssueBody.parse(req.body);
    const token = `xrenew_share_${randomBytes(32).toString('base64url')}`;
    const expires_at = new Date(Date.now() + linkDays * day).toISOString();
    const result = await db.transaction(async () => {
      const link = await db.prepare(`INSERT INTO membership_shared_renewal_links(token_hash,days,max_uses,expires_at)
        VALUES(?,?,?,?) RETURNING id,days,max_uses,used_count,expires_at`).get(hashToken(token), days, max_uses, expires_at) as SharedRenewal;
      await writeAudit(req, 'user.renewal.share', 'renewal_link', link.id, { days, max_uses, expires_at }, 201);
      return { ...link, token };
    });
    return reply.code(201).send(result);
  });

  app.post('/api/users/:id/renewal-link', { preHandler: requireAdmin }, async (req, reply) => {
    reply.header('Cache-Control', 'no-store');
    const { id } = UserId.parse(req.params);
    const { days } = IssueBody.parse(req.body);
    const token = `xrenew_${randomBytes(32).toString('base64url')}`;
    const result = await db.transaction(async () => {
      const account = await lockAccount(id);
      if (!account) return 'missing';
      if (!canRenew(account)) return 'ineligible';
      const expires_at = new Date(Date.now() + linkDays * day).toISOString();
      await db.prepare(`INSERT INTO membership_renewal_links(user_id,token_hash,days,expires_at) VALUES(?,?,?,?)
        ON CONFLICT(user_id) DO UPDATE SET token_hash=excluded.token_hash,days=excluded.days,
          expires_at=excluded.expires_at,redeemed_expire_at=NULL`).run(id, hashToken(token), days, expires_at);
      await writeAudit(req, 'user.renewal.issue', 'user', id, { days, expires_at }, 201);
      return { token, expires_at };
    });
    if (result === 'missing') return reply.code(404).send({ error: '用户不存在' });
    if (result === 'ineligible') return reply.code(409).send({ error: '只能为已启用且设有到期时间的普通账号生成续费链接' });
    return reply.code(201).send(result);
  });

  const publicOptions = { config: { rateLimit: { max: config.loginRateLimitMax, timeWindow: config.loginRateLimitWindow } } };
  app.post('/api/auth/renewal/preview', publicOptions, async (req, reply) => {
    reply.header('Cache-Control', 'no-store');
    const { token } = TokenBody.parse(req.body);
    if (token.startsWith('xrenew_share_')) {
      const link = await db.prepare(`SELECT days,max_uses,used_count,expires_at
        FROM membership_shared_renewal_links WHERE token_hash=?`).get(hashToken(token)) as SharedRenewal | undefined;
      if (!link || Date.parse(link.expires_at) <= Date.now()) return reply.code(410).send(unavailable);
      return { shared: true, days: link.days, remaining_uses: link.max_uses - link.used_count, renewed_until: null };
    }
    const row = await db.prepare(`SELECT l.days,l.expires_at,l.redeemed_expire_at,u.id,u.username,u.role,u.enabled,u.expire_at
      FROM membership_renewal_links l JOIN users u ON u.id=l.user_id WHERE l.token_hash=?`)
      .get(hashToken(token)) as (Account & Omit<Renewal, 'user_id'>) | undefined;
    if (!canRenew(row) || Date.parse(row.expires_at) <= Date.now()) return reply.code(410).send(unavailable);
    return { username: row.username, days: row.days, renewed_until: row.redeemed_expire_at };
  });

  app.post('/api/auth/renewal/redeem', publicOptions, async (req, reply) => {
    reply.header('Cache-Control', 'no-store');
    const input = RedeemBody.parse(req.body);
    const { token } = input;
    const hash = hashToken(token);
    if ('username' in input) {
      const candidate = await db.prepare('SELECT id,password_hash FROM users WHERE username=?').get(input.username) as
        { id: number; password_hash: string } | undefined;
      const passwordOk = await verifyPassword(input.password, candidate?.password_hash || DUMMY_PASSWORD_HASH);
      if (!candidate || !passwordOk) return reply.code(403).send({ error: '账号或密码错误' });

      const outcome = await db.transaction(async () => {
        const link = await db.prepare(`SELECT id,days,max_uses,used_count,expires_at
          FROM membership_shared_renewal_links WHERE token_hash=? FOR UPDATE`).get(hash) as SharedRenewal | undefined;
        if (!link || Date.parse(link.expires_at) <= Date.now()) return 'unavailable';
        const account = await lockAccount(candidate.id);
        if (!canRenew(account) || account.password_hash !== candidate.password_hash || account.username !== input.username) return 'ineligible';
        const prior = await db.prepare(`SELECT renewed_expire_at FROM membership_shared_renewal_uses
          WHERE link_id=? AND user_id=?`).get(link.id, account.id);
        if (prior) return { renewed_until: prior.renewed_expire_at as string };
        if (link.used_count >= link.max_uses) return 'exhausted';

        const now = Date.now();
        if (Date.parse(link.expires_at) <= now) return 'unavailable';
        const renewed_until = renewedExpiry(account.expire_at, link.days, now);
        await db.prepare('UPDATE users SET expire_at=? WHERE id=?').run(renewed_until, account.id);
        await db.prepare(`INSERT INTO membership_shared_renewal_uses(link_id,user_id,renewed_expire_at)
          VALUES(?,?,?)`).run(link.id, account.id, renewed_until);
        await db.prepare('UPDATE membership_shared_renewal_links SET used_count=used_count+1 WHERE id=?').run(link.id);
        await writeAudit(req, 'user.renewal.redeem', 'user', account.id,
          { link_id: link.id, days: link.days, before: account.expire_at, renewed_until });
        return { renewed_until };
      });
      if (outcome === 'unavailable') return reply.code(410).send(unavailable);
      if (outcome === 'ineligible') return reply.code(403).send({ error: '该账号当前无法使用续费链接' });
      if (outcome === 'exhausted') return reply.code(409).send(exhausted);
      return outcome;
    }

    const result = await db.transaction(async () => {
      const lookup = await db.prepare('SELECT user_id FROM membership_renewal_links WHERE token_hash=?').get(hash) as Pick<Renewal, 'user_id'> | undefined;
      if (!lookup) return null;
      // Issuance and redemption both lock the user before changing the link.
      const account = await lockAccount(lookup.user_id);
      if (!canRenew(account)) return null;
      const link = await db.prepare('SELECT * FROM membership_renewal_links WHERE user_id=? AND token_hash=?').get(account.id, hash) as Renewal | undefined;
      const now = Date.now();
      if (!link || Date.parse(link.expires_at) <= now) return null;
      if (link.redeemed_expire_at) return { renewed_until: link.redeemed_expire_at };
      const renewed_until = renewedExpiry(account.expire_at, link.days, now);
      await db.prepare('UPDATE users SET expire_at=? WHERE id=?').run(renewed_until, account.id);
      await db.prepare('UPDATE membership_renewal_links SET redeemed_expire_at=? WHERE user_id=?').run(renewed_until, account.id);
      await writeAudit(req, 'user.renewal.redeem', 'user', account.id, { days: link.days, before: account.expire_at, renewed_until });
      return { renewed_until };
    });
    if (!result) return reply.code(410).send(unavailable);
    return result;
  });
}
