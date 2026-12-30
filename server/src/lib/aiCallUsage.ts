import { randomUUID } from 'node:crypto';
import type { FastifyInstance, FastifyRequest } from 'fastify';
import { db, databaseReadOnly } from '../db';
import { USAGE_TIMEZONE, usageDay, usageMinute, usageRange, type UsagePreset } from './aiUsageRange';
export { USAGE_TIMEZONE, usageDay } from './aiUsageRange';
const mcpInjections = new Set<string>();
let nextMinuteCleanup = 0;
type MeteredRequest = FastifyRequest & {
  suppressAiUsage?: boolean;
  mcpUsageFailed?: boolean;
  aiPrincipal?: { token_id: number };
  user?: { uid: number; role: string };
};
export async function forwardMcpRequest<T>(operation: (marker: string) => PromiseLike<T>): Promise<T> {
  const marker = randomUUID();
  mcpInjections.add(marker);
  try { return await operation(marker); }
  finally { mcpInjections.delete(marker); }
}
export async function initAiCallUsage() {
  if (databaseReadOnly) return;
  await db.exec(`CREATE TABLE IF NOT EXISTS ai_call_usage_meta (
    id INTEGER PRIMARY KEY CHECK(id=1), started_at TEXT NOT NULL
  )`);
  await db.exec(`CREATE TABLE IF NOT EXISTS ai_call_usage_daily (
    day TEXT NOT NULL, user_id BIGINT NOT NULL, token_id BIGINT NOT NULL,
    channel TEXT NOT NULL CHECK(channel IN ('api','mcp')),
    role_group TEXT NOT NULL CHECK(role_group IN ('admin','user')),
    calls BIGINT NOT NULL DEFAULT 0 CHECK(calls>=0),
    failed BIGINT NOT NULL DEFAULT 0 CHECK(failed>=0 AND failed<=calls),
    last_called_at TEXT NOT NULL,
    PRIMARY KEY(day,user_id,token_id,channel,role_group)
  )`);
  await db.exec('CREATE INDEX IF NOT EXISTS idx_ai_usage_user_day ON ai_call_usage_daily(user_id,day)');
  await db.exec('CREATE INDEX IF NOT EXISTS idx_ai_usage_token ON ai_call_usage_daily(token_id)');
  await db.prepare('INSERT INTO ai_call_usage_meta(id,started_at) VALUES(1,?) ON CONFLICT(id) DO NOTHING').run(new Date().toISOString());
  await db.exec('ALTER TABLE ai_call_usage_meta ADD COLUMN IF NOT EXISTS minute_started_at TEXT');
  await db.exec(`CREATE TABLE IF NOT EXISTS ai_call_usage_minute (
    minute TEXT NOT NULL, day TEXT NOT NULL, user_id BIGINT NOT NULL, token_id BIGINT NOT NULL,
    channel TEXT NOT NULL CHECK(channel IN ('api','mcp')),
    role_group TEXT NOT NULL CHECK(role_group IN ('admin','user')),
    calls BIGINT NOT NULL CHECK(calls>=0), failed BIGINT NOT NULL CHECK(failed>=0 AND failed<=calls),
    last_called_at TEXT NOT NULL,
    PRIMARY KEY(minute,user_id,token_id,channel,role_group)
  )`);
  await db.exec('CREATE INDEX IF NOT EXISTS idx_ai_usage_minute_user ON ai_call_usage_minute(user_id,minute)');
  await db.prepare('UPDATE ai_call_usage_meta SET minute_started_at=? WHERE id=1 AND minute_started_at IS NULL').run(new Date().toISOString());
  await pruneAiCallUsage();
}
export async function pruneAiCallUsage(at = new Date()) {
  if (databaseReadOnly) return;
  const cutoff = usageMinute(new Date(at.getTime() - 48 * 60 * 60_000));
  await db.prepare('DELETE FROM ai_call_usage_minute WHERE minute<?').run(cutoff);
  nextMinuteCleanup = Date.now() + 60 * 60_000;
}
export async function recordAiCall(input: {
  userId: number; tokenId: number; role: string; channel: 'api' | 'mcp'; failed: boolean;
}, at = new Date()) {
  if (databaseReadOnly) return;
  // Both resolutions commit together. Never count a call in just one of them.
  await db.prepare(`WITH daily AS (INSERT INTO ai_call_usage_daily(day,user_id,token_id,channel,role_group,calls,failed,last_called_at)
    VALUES(?,?,?,?,?,1,?,?)
    ON CONFLICT(day,user_id,token_id,channel,role_group) DO UPDATE SET
      calls=ai_call_usage_daily.calls+1, failed=ai_call_usage_daily.failed+excluded.failed,
      last_called_at=GREATEST(ai_call_usage_daily.last_called_at,excluded.last_called_at)
      RETURNING day,user_id,token_id,channel,role_group, last_called_at)
    INSERT INTO ai_call_usage_minute(minute,day,user_id,token_id,channel,role_group,calls,failed,last_called_at)
      SELECT ?,day,user_id,token_id,channel,role_group,1,?,? FROM daily WHERE true
    ON CONFLICT(minute,user_id,token_id,channel,role_group) DO UPDATE SET
      calls=ai_call_usage_minute.calls+1, failed=ai_call_usage_minute.failed+excluded.failed,
      last_called_at=GREATEST(ai_call_usage_minute.last_called_at,excluded.last_called_at)`)
    .run(usageDay(at), input.userId, input.tokenId, input.channel,
      input.role === 'admin' ? 'admin' : 'user', input.failed ? 1 : 0, at.toISOString(),
      usageMinute(at), input.failed ? 1 : 0, at.toISOString());
  if (Date.now() >= nextMinuteCleanup) {
    nextMinuteCleanup = Date.now() + 60 * 60_000;
    // Cleanup cannot fail or roll back a successfully recorded call.
    void pruneAiCallUsage().catch(() => {nextMinuteCleanup = Date.now() + 60_000;});
  }
}
export function installAiCallUsageHooks(app: FastifyInstance) {
  app.addHook('onRequest', async (request) => {
    const marker = request.headers['x-assetx-mcp-internal'];
    (request as MeteredRequest).suppressAiUsage = typeof marker === 'string' && mcpInjections.delete(marker);
    delete request.headers['x-assetx-mcp-internal'];
  });
  app.addHook('onSend', async (request, _reply, payload) => {
    if (request.routeOptions.url === '/api/mcp' && typeof payload === 'string') {
      try {
        const rpc = JSON.parse(payload);
        (request as MeteredRequest).mcpUsageFailed = Boolean(rpc.error || rpc.result?.isError);
      } catch { /* Non-JSON errors are classified by HTTP status. */ }
    }
    return payload;
  });
  app.addHook('onResponse', async (request, reply) => {
    const req = request as MeteredRequest;
    if (databaseReadOnly || req.suppressAiUsage || !req.aiPrincipal || !req.user) return;
    const path = req.routeOptions.url || '';
    let channel: 'api' | 'mcp';
    if (path === '/api/mcp') {
      const message = req.body as { jsonrpc?: string; method?: string } | null;
      if (!message || Array.isArray(message) || message.jsonrpc !== '2.0' || message.method !== 'tools/call') return;
      channel = 'mcp';
    } else if (path.startsWith('/api/ai/v1/')) {
      // The local adapter marker affects accounting only, never access control.
      channel = req.headers['x-assetx-client'] === 'mcp' ? 'mcp' : 'api';
    } else return;
    try {
      await recordAiCall({userId: req.user.uid, tokenId: req.aiPrincipal.token_id,
        role: req.user.role, channel, failed: reply.statusCode >= 400 || Boolean(req.mcpUsageFailed)});
    } catch (error) {
      req.log.error({code: (error as {code?: string})?.code}, 'AI call counter could not be persisted');
    }
  });
}
const aggregateFields = `
  COALESCE(SUM(CASE WHEN a.channel='api' THEN a.calls ELSE 0 END),0) AS api_calls,
  COALESCE(SUM(CASE WHEN a.channel='mcp' THEN a.calls ELSE 0 END),0) AS mcp_calls,
  COALESCE(SUM(CASE WHEN a.channel='api' THEN a.failed ELSE 0 END),0) AS api_failed,
  COALESCE(SUM(CASE WHEN a.channel='mcp' THEN a.failed ELSE 0 END),0) AS mcp_failed,
  COALESCE(SUM(CASE WHEN a.channel='api' AND a.day=? THEN a.calls ELSE 0 END),0) AS today_api_calls,
  COALESCE(SUM(CASE WHEN a.channel='mcp' AND a.day=? THEN a.calls ELSE 0 END),0) AS today_mcp_calls,
  COALESCE(SUM(a.calls),0) AS total_calls, MAX(a.last_called_at) AS last_called_at`;
const numericFields = ['api_calls','mcp_calls','api_failed','mcp_failed','today_api_calls','today_mcp_calls','total_calls'] as const;
function counts(row: Record<string, any> = {}) {
  return Object.fromEntries(numericFields.map(field => [field, Number(row[field] || 0)])) as Record<typeof numericFields[number], number>;
}
export async function readAiCallUsage(options: {
  userId?: number; scope: 'all' | 'admin' | 'user'; q: string; page: number; size: number; preset?: UsagePreset;
}, at = new Date()) {
  // Cards, detail rows and total all see the same snapshot while calls arrive.
  return db.transaction(async () => {
  await db.exec('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY');
  const day = usageDay(at);
  const range = usageRange(options.preset, at);
  const table = range.precision === 'minute' ? 'ai_call_usage_minute' : 'ai_call_usage_daily';
  const conditions = options.userId === undefined ? [] : ['a.user_id=?'];
  const params: (number | string)[] = options.userId === undefined ? [] : [options.userId];
  const meta = await db.prepare('SELECT started_at,minute_started_at FROM ai_call_usage_meta WHERE id=1').get();
  if (range.precision === 'minute') {
    conditions.push('a.minute>=? AND a.minute<=?');
    params.push(range.start!, usageMinute(at));
  } else {
    if (range.startDay) {conditions.push('a.day>=?');params.push(range.startDay);}
    conditions.push('a.day<?');params.push(range.endDay);
  }
  const where = conditions.length ? 'WHERE '+conditions.join(' AND ') : '';
  const rows = await db.prepare(`SELECT a.role_group,${aggregateFields} FROM ${table} a ${where} GROUP BY a.role_group`).all(day,day,...params);
  const groups = {all: counts(), admin: counts(), user: counts()};
  for (const row of rows) {
    const role = row.role_group as 'admin' | 'user';
    groups[role] = counts(row);
    for (const key of numericFields) groups.all[key] += groups[role][key];
  }
  if (options.scope !== 'all') {conditions.push('a.role_group=?');params.push(options.scope);}
  if (options.q) {conditions.push('LOWER(COALESCE(u.username,\'\')) LIKE ?');params.push('%'+options.q.toLowerCase()+'%');}
  const filtered = conditions.length ? 'WHERE '+conditions.join(' AND ') : '';
  const total = Number((await db.prepare(`SELECT COUNT(DISTINCT a.user_id) AS c FROM ${table} a LEFT JOIN users u ON u.id=a.user_id ${filtered}`).get(...params)).c);
  const users = await db.prepare(`SELECT a.user_id,u.username,u.role,${aggregateFields}
    FROM ${table} a LEFT JOIN users u ON u.id=a.user_id ${filtered}
    GROUP BY a.user_id,u.username,u.role ORDER BY total_calls DESC,a.user_id LIMIT ? OFFSET ?`)
    .all(day,day,...params,options.size,(options.page-1)*options.size);
  const availableSince = range.precision === 'minute' ? meta?.minute_started_at : meta?.started_at;
  const partial = Boolean(range.start && (!availableSince || availableSince > range.start));
  return {groups, users: users.map(row => ({user_id: row.user_id,
    username: row.username || '已删除用户 #'+row.user_id, role: row.role || 'deleted',
    ...counts(row), last_called_at: row.last_called_at})), total, page: options.page, size: options.size,
    today: day, timezone: USAGE_TIMEZONE, started_at: meta?.started_at || null,
    range: {preset: range.preset, start: range.start, end: range.end, precision: range.precision,
      available_since: availableSince || null, partial}};
  });
}
