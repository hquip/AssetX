import crypto from 'node:crypto';
import type { FastifyInstance, FastifyRequest, FastifyReply } from 'fastify';
import { requireAdmin, verifyToken } from '../auth';

const COOKIE = '__Host-assetx_ghost';
const SESSION_MS = 60 * 60_000;
const MAX_SESSIONS = 256;
const cookieValue = (req: FastifyRequest) => {
  const value = (req.headers.cookie || '')
    .split(';')
    .map((part) => part.trim())
    .find((part) => part.startsWith(`${COOKIE}=`))
    ?.slice(COOKIE.length + 1);
  return value && /^[A-Za-z0-9_-]{43}$/.test(value) ? value : undefined;
};
const sessionKey = (value: string) => crypto.createHash('sha256').update(value).digest('hex');

// Caddy checks every /ghostpanel/* request here. The opaque, HttpOnly cookie
// grants only Ghost access; ordinary X API routes still require a Bearer JWT.
export default async function ghostRoutes(app: FastifyInstance) {
  const sessions = new Map<string, { token: string; expires: number }>();
  app.addHook('onClose', async () => {
    sessions.clear();
  });

  function sameOrigin(req: FastifyRequest, reply: FastifyReply) {
    const site = req.headers['sec-fetch-site'];
    if (site && site !== 'same-origin' && site !== 'none') {
      reply.code(403).send({ error: 'forbidden' });
      return false;
    }
    const origin = req.headers.origin;
    if (origin) {
      try {
        if (new URL(origin).host !== req.headers.host) throw new Error('foreign origin');
      } catch {
        reply.code(403).send({ error: 'forbidden' });
        return false;
      }
    }
    return true;
  }

  function setCookie(reply: FastifyReply, value: string, maxAge: number) {
    reply.header('Cache-Control', 'no-store');
    reply.header(
      'Set-Cookie',
      `${COOKIE}=${value}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${maxAge}`,
    );
  }

  app.post('/api/ghost/session', { preHandler: requireAdmin }, async (req, reply) => {
    if (!sameOrigin(req, reply)) return;
    const token = String(req.headers.authorization).replace(/^Bearer\s+/i, '');
    const payload = verifyToken(token);
    const now = Date.now();
    const expires = Math.min(now + SESSION_MS, Number(payload.exp) * 1000);
    if (!Number.isFinite(expires) || expires <= now) {
      return reply.code(401).send({ error: 'invalid token' });
    }
    for (const [key, session] of sessions) {
      if (session.expires <= now) sessions.delete(key);
    }
    const previous = cookieValue(req);
    const value =
      previous && sessions.has(sessionKey(previous))
        ? previous
        : crypto.randomBytes(32).toString('base64url');
    if (!sessions.has(sessionKey(value)) && sessions.size >= MAX_SESSIONS) {
      sessions.delete(sessions.keys().next().value!);
    }
    sessions.set(sessionKey(value), { token, expires });
    setCookie(reply, value, Math.max(1, Math.floor((expires - now) / 1000)));
    return { ok: true, expires_at: new Date(expires).toISOString() };
  });

  app.delete('/api/ghost/session', async (req, reply) => {
    if (!sameOrigin(req, reply)) return;
    const value = cookieValue(req);
    if (value) sessions.delete(sessionKey(value));
    setCookie(reply, '', 0);
    return reply.code(204).send();
  });

  app.get('/api/ghost/auth', async (req, reply) => {
    reply.header('Cache-Control', 'no-store');
    if (!sameOrigin(req, reply)) return;
    const value = cookieValue(req);
    const key = value ? sessionKey(value) : '';
    const session = sessions.get(key);
    if (!session || session.expires <= Date.now()) {
      sessions.delete(key);
      return reply.code(401).send({ error: '请先以管理员身份登录 X 并打开 Ghost 采集' });
    }
    // Recheck role, enabled, expiry and password version on every request.
    // Cookie possession never bypasses the existing account authorization.
    req.headers.authorization = `Bearer ${session.token}`;
    await requireAdmin(req, reply);
    if (reply.sent) {
      sessions.delete(key);
      return;
    }
    return reply.code(204).send();
  });
}
