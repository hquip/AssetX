import crypto from 'node:crypto';
import jwt, { type JwtPayload, type SignOptions } from 'jsonwebtoken';
import type { FastifyRequest, FastifyReply } from 'fastify';
import { config, DEVELOPMENT_DEFAULTS } from './config';
import { db, databaseReadOnly } from './db';
import { isTransientDatabaseError } from './lib/databaseErrors';

const SCRYPT_KEY_LENGTH = 64;
const JWT_ISSUER = 'assetx';
const JWT_AUDIENCE = 'assetx-api';
const AI_TOKEN_PREFIX = 'xai_';
const AI_TOKEN_MAX_LENGTH = 128;
const AI_LAST_USED_WRITE_INTERVAL = 5 * 60_000;

export const AI_SCOPES = [
  'assets:read',
  'metadata:read',
  'intelligence:read',
  'assets:raw',
] as const;
export type AiScope = (typeof AI_SCOPES)[number];

export const DUMMY_PASSWORD_HASH = `${'0'.repeat(32)}:${'0'.repeat(SCRYPT_KEY_LENGTH * 2)}`;

interface AuthTokenPayload extends JwtPayload {
  uid: number;
  username: string;
  role: string;
  pv: string;
}

function scrypt(password: string, salt: string): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    crypto.scrypt(password, salt, SCRYPT_KEY_LENGTH, (error, derivedKey) => {
      if (error) reject(error);
      else resolve(derivedKey);
    });
  });
}

function passwordVersion(passwordHash: string): string {
  return crypto.createHmac('sha256', config.jwtSecret).update(passwordHash).digest('base64url');
}

function safeStringEqual(a: string, b: string): boolean {
  const left = Buffer.from(a);
  const right = Buffer.from(b);
  return left.length === right.length && crypto.timingSafeEqual(left, right);
}

export function digestAiToken(token: string): string {
  return crypto.createHash('sha256').update(token).digest('hex');
}

export function parseAiScopes(value: unknown): AiScope[] {
  if (typeof value !== 'string') return [];
  try {
    const parsed = JSON.parse(value);
    if (!Array.isArray(parsed)) return [];
    const allowed = new Set<string>(AI_SCOPES);
    return [
      ...new Set(
        parsed.filter((scope): scope is AiScope => typeof scope === 'string' && allowed.has(scope)),
      ),
    ];
  } catch {
    return [];
  }
}

export async function hashPassword(pw: string): Promise<string> {
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = (await scrypt(pw, salt)).toString('hex');
  return `${salt}:${hash}`;
}

export async function verifyPassword(pw: string, stored: string): Promise<boolean> {
  const [salt, hash] = stored.split(':');
  if (!salt || !hash || !/^[a-f0-9]{32}$/i.test(salt) || !/^[a-f0-9]{128}$/i.test(hash)) {
    return false;
  }
  const test = (await scrypt(pw, salt)).toString('hex');
  const a = Buffer.from(hash, 'hex');
  const b = Buffer.from(test, 'hex');
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

export function signToken(
  payload: Pick<AuthTokenPayload, 'uid' | 'username' | 'role'>,
  passwordHash: string,
): string {
  return jwt.sign({ ...payload, pv: passwordVersion(passwordHash) }, config.jwtSecret, {
    algorithm: 'HS256',
    expiresIn: config.jwtExpires as SignOptions['expiresIn'],
    issuer: JWT_ISSUER,
    audience: JWT_AUDIENCE,
  });
}

export function verifyToken(token: string): AuthTokenPayload {
  const payload = jwt.verify(token, config.jwtSecret, {
    algorithms: ['HS256'],
    issuer: JWT_ISSUER,
    audience: JWT_AUDIENCE,
  });
  if (
    typeof payload === 'string' ||
    !Number.isInteger(payload.uid) ||
    typeof payload.username !== 'string' ||
    typeof payload.role !== 'string' ||
    typeof payload.pv !== 'string'
  ) {
    throw new Error('invalid token payload');
  }
  return payload as AuthTokenPayload;
}

export function isMembershipExpired(expireAt?: string | null): boolean {
  if (!expireAt) return false;
  const t = Date.parse(expireAt);
  return !Number.isFinite(t) || t < Date.now();
}

export async function assertNoDevelopmentCredentialsInDatabase(): Promise<void> {
  if (!config.isProduction) return;

  const legacyAdmin: any = await db
    .prepare('SELECT password_hash FROM users WHERE username=?')
    .get(DEVELOPMENT_DEFAULTS.adminUser);
  if (
    legacyAdmin &&
    (await verifyPassword(DEVELOPMENT_DEFAULTS.adminPassword, legacyAdmin.password_hash))
  ) {
    throw new Error('The database still contains the development admin credential');
  }

  const legacyToken = await db
    .prepare('SELECT id FROM ingest_tokens WHERE token=? AND enabled=1')
    .get(DEVELOPMENT_DEFAULTS.ingestToken);
  if (legacyToken) {
    throw new Error('The database still contains the enabled development ingest token');
  }
}

/** 用户 JWT 鉴权 preHandler */
export async function requireAuth(req: FastifyRequest, reply: FastifyReply) {
  const h = (req.headers.authorization || '') as string;
  const m = h.match(/^Bearer\s+(.+)$/i);
  if (!m || m[1].length > 4096) return reply.code(401).send({ error: 'unauthorized' });
  try {
    const payload = verifyToken(m[1]);
    const u: any = await db
      .prepare(
        `SELECT id,username,password_hash,role,plan,expire_at,enabled,ai_access_enabled,
        src_quota,src_swap_limit,src_swap_used FROM users WHERE id=?`,
      )
      .get(payload.uid);
    if (!u) return reply.code(401).send({ error: 'invalid token' });
    if (!u.enabled) return reply.code(401).send({ error: '账号已停用' });
    if (!safeStringEqual(payload.pv, passwordVersion(u.password_hash))) {
      return reply.code(401).send({ error: 'invalid token' });
    }
    if (isMembershipExpired(u.expire_at)) {
      return reply.code(403).send({ error: '会员已过期', expire_at: u.expire_at });
    }
    (req as any).user = {
      uid: u.id,
      username: u.username,
      role: u.role,
      plan: u.plan,
      expire_at: u.expire_at,
      enabled: Boolean(u.enabled),
      ai_access_enabled: Boolean(u.ai_access_enabled),
      src_quota: Number(u.src_quota),
      src_swap_limit: Number(u.src_swap_limit),
      src_swap_used: Number(u.src_swap_used),
    };
  } catch (error) {
    if (isTransientDatabaseError(error)) throw error;
    return reply.code(401).send({ error: 'invalid token' });
  }
}

/** AI 只读接口鉴权：仅接受绑定用户的 xai_ Token。 */
export async function requireAiToken(req: FastifyRequest, reply: FastifyReply) {
  const h = String(req.headers.authorization || '');
  const m = h.match(/^Bearer\s+(.+)$/i);
  if (!m || m[1].length > AI_TOKEN_MAX_LENGTH || !m[1].startsWith(AI_TOKEN_PREFIX)) {
    return reply.code(401).send({ error: 'invalid ai token' });
  }

  const row: any = await db
    .prepare(
      `SELECT
      t.id AS token_id,t.user_id,t.name AS token_name,t.scopes,t.enabled AS token_enabled,
      t.expires_at AS token_expires_at,t.last_used_at,
      u.username,u.role,u.plan,u.expire_at,u.enabled AS user_enabled,u.ai_access_enabled,
      u.src_quota,u.src_swap_limit,u.src_swap_used
    FROM ai_api_tokens t
    JOIN users u ON u.id=t.user_id
    WHERE t.token_hash=?`,
    )
    .get(digestAiToken(m[1]));
  if (!row) return reply.code(401).send({ error: 'invalid ai token' });
  if (!row.token_enabled) return reply.code(403).send({ error: 'ai token disabled' });
  if (!row.user_enabled) return reply.code(403).send({ error: 'user disabled' });
  if (row.role !== 'admin' && !row.ai_access_enabled) {
    return reply.code(403).send({ error: 'ai access revoked' });
  }
  if (isMembershipExpired(row.expire_at)) {
    return reply.code(403).send({ error: 'membership expired', expire_at: row.expire_at });
  }
  if (isMembershipExpired(row.token_expires_at)) {
    return reply.code(403).send({ error: 'ai token expired', expire_at: row.token_expires_at });
  }

  const scopes = parseAiScopes(row.scopes);
  if (!scopes.length) return reply.code(403).send({ error: 'ai token has no scopes' });
  (req as any).user = {
    uid: row.user_id,
    username: row.username,
    role: row.role,
    plan: row.plan,
    expire_at: row.expire_at,
    enabled: true,
    ai_access_enabled: Boolean(row.ai_access_enabled),
    src_quota: Number(row.src_quota),
    src_swap_limit: Number(row.src_swap_limit),
    src_swap_used: Number(row.src_swap_used),
  };
  (req as any).aiPrincipal = {
    token_id: row.token_id,
    token_name: row.token_name,
    scopes,
    expires_at: row.token_expires_at,
  };
  reply.header('Cache-Control', 'private, no-store');

  const lastUsed = row.last_used_at ? Date.parse(row.last_used_at) : Number.NaN;
  // The API process records usage before dispatching read work. The read worker
  // revalidates the token and user, without writing through its read-only handle.
  if (
    !databaseReadOnly &&
    (!Number.isFinite(lastUsed) || Date.now() - lastUsed >= AI_LAST_USED_WRITE_INTERVAL)
  ) {
    await db
      .prepare('UPDATE ai_api_tokens SET last_used_at=?,last_used_ip=? WHERE id=?')
      .run(new Date().toISOString(), req.ip || '', row.token_id);
  }
}

export function requireAiScopes(...required: AiScope[]) {
  return async (req: FastifyRequest, reply: FastifyReply) => {
    const granted = new Set<AiScope>((req as any).aiPrincipal?.scopes || []);
    if (!required.every((scope) => granted.has(scope))) {
      return reply.code(403).send({ error: 'insufficient ai scope', required });
    }
  };
}

export function hasAiScope(req: FastifyRequest, scope: AiScope): boolean {
  return ((req as any).aiPrincipal?.scopes || []).includes(scope);
}

/** 管理员权限 preHandler */
export async function requireAdmin(req: FastifyRequest, reply: FastifyReply) {
  await requireAuth(req, reply);
  if (reply.sent) return;
  if ((req as any).user?.role !== 'admin') {
    return reply.code(403).send({ error: 'forbidden' });
  }
}

/** 管理员与操作员权限 preHandler */
export async function requireOperator(req: FastifyRequest, reply: FastifyReply) {
  await requireAuth(req, reply);
  if (reply.sent) return;
  if (!['admin', 'operator'].includes((req as any).user?.role)) {
    return reply.code(403).send({ error: 'forbidden' });
  }
}

/** 收集工具上报：校验 ingest_tokens */
export async function requireIngestToken(req: FastifyRequest, reply: FastifyReply) {
  const h = (req.headers.authorization || '') as string;
  const m = h.match(/^Bearer\s+(.+)$/i);
  if (!m || m[1].length > 4096) return reply.code(401).send({ error: 'missing ingest token' });
  const row: any = await db
    .prepare('SELECT id,token,name,source,enabled FROM ingest_tokens WHERE token=?')
    .get(m[1]);
  if (!row) return reply.code(401).send({ error: 'invalid ingest token' });
  if (!row.enabled) return reply.code(403).send({ error: 'ingest token disabled' });
  await db
    .prepare('UPDATE ingest_tokens SET last_used_at=? WHERE id=?')
    .run(new Date().toISOString(), row.id);
  (req as any).ingestToken = row;
}
