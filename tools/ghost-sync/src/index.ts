/**
 * Ghost (agent_ai) → AssetX 资产同步器
 *
 * 只读 sessions.db，按 assets.id 水位增量推送到 POST /api/v1/ingest。
 *
 *   pnpm start -- --db <sessions.db> --api http://127.0.0.1:3000 --token <ingest-token>
 *   pnpm start -- --full --include-raw --include-checkpoints --watch --interval 30
 *
 * 环境变量：GHOST_DB / ASSETX_API / ASSETX_TOKEN / ASSETX_SOURCE / ASSETX_VENDOR
 */
import { DatabaseSync } from 'node:sqlite';
import fs from 'node:fs';
import path from 'node:path';
import { randomUUID } from 'node:crypto';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));

export type CliOptions = {
  db: string;
  api: string;
  token: string;
  source: string;
  vendor: string;
  watermark: string;
  batch: number;
  limit: number;
  fromId: number;
  interval: number;
  timeout: number;
  deadLetter: string;
  includeRaw: boolean;
  includeCheckpoints: boolean;
  watch: boolean;
  dryRun: boolean;
  full: boolean;
};

export type SyncIdentity = {
  database: string;
  api: string;
  source: string;
  includeRaw: boolean;
};

export type Watermark = {
  version: 1;
  identity: SyncIdentity;
  lastAssetId: number;
  lastCheckpointAt: string;
  lastCheckpointId: string;
};

type GhostAssetRow = {
  id: number | bigint;
  session_id: number | bigint;
  data: string;
  created_at: string;
  is_raw: number;
};

type GhostSession = {
  id: number;
  name: string;
  query: string | null;
  targets: string | null;
  asset_count: number | null;
  created_at: string | null;
};

type IngestTask = {
  ext_id?: string;
  name?: string;
  targets?: string;
  node?: string;
  status?: string;
  progress?: number;
  found?: number;
  raw?: unknown;
};

type CheckpointRow = {
  id: string;
  request: string;
  status: string;
  stage_states: string;
  created_at: string;
  updated_at: string;
  cursor_at: string;
};

export class CliError extends Error {}

export class HttpResponseError extends Error {
  readonly retryable: boolean;
  readonly retryAfterMs: number | undefined;

  constructor(message: string, readonly status: number, retryAfterMs?: number) {
    super(message);
    this.name = 'HttpResponseError';
    this.retryable = status === 429 || status >= 500;
    this.retryAfterMs = retryAfterMs;
  }
}

export class RetryableRequestError extends Error {
  readonly retryable = true;

  constructor(message: string, options?: ErrorOptions) {
    super(message, options);
    this.name = 'RetryableRequestError';
  }
}

class ShutdownError extends Error {
  constructor() {
    super('同步器正在退出');
    this.name = 'ShutdownError';
  }
}

class DataBarrierError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'DataBarrierError';
  }
}

function arg(args: string[], name: string, fallback = ''): string {
  const i = args.indexOf(name);
  if (i >= 0 && args[i + 1]) return args[i + 1];
  const p = args.find((a) => a.startsWith(name + '='));
  return p ? p.slice(name.length + 1) : fallback;
}
function has(args: string[], name: string) {
  return args.includes(name);
}
function num(args: string[], name: string, fallback: number) {
  const v = arg(args, name);
  return v ? Number(v) : fallback;
}

function normalizedApi(value: string): string {
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    throw new CliError(`--api 不是有效 URL: ${value}`);
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    throw new CliError('--api 仅支持 http:// 或 https://');
  }
  if (url.username || url.password || url.search || url.hash) {
    throw new CliError('--api 不应包含凭据、查询参数或片段');
  }
  return url.toString().replace(/\/$/, '');
}

function safeInteger(name: string, value: number, min: number, max = Number.MAX_SAFE_INTEGER): number {
  if (!Number.isSafeInteger(value) || value < min || value > max) {
    throw new CliError(`${name} 必须是 ${min} 到 ${max} 之间的整数`);
  }
  return value;
}

function finiteNumber(name: string, value: number, min: number, max: number): number {
  if (!Number.isFinite(value) || value < min || value > max) {
    throw new CliError(`${name} 必须是 ${min} 到 ${max} 之间的数字`);
  }
  return value;
}

function comparablePath(value: string): string {
  const normalized = path.normalize(value);
  return process.platform === 'win32' ? normalized.toLowerCase() : normalized;
}

export function parseCli(argv: string[]): CliOptions {
  if (has(argv, '-h') || has(argv, '--help')) {
    console.log(`ghost-sync — 把 Ghost sessions.db 同步到 AssetX

用法:
  pnpm start -- [选项]

选项:
  --db <path>              Ghost SQLite 路径 (env GHOST_DB)
  --api <url>              AssetX 根地址 (env ASSETX_API, 默认 http://127.0.0.1:3000)
  --token <tok>            ingest Bearer token (env ASSETX_TOKEN)
  --source <name>          来源标记，默认 ghost
  --vendor <name>          显式指定厂商名；缺省不设置厂商
  --watermark <file>       水位文件，默认 ./.watermark.json
  --dead-letter <file>     解析失败记录，默认 <watermark>.dead-letter.ndjson
  --batch <n>              每批条数，默认 200
  --limit <n>              本次最多推送条数，0=不限制
  --from-id <n>            从该 assets.id 之后开始（覆盖水位中的 lastAssetId）
  --interval <sec>         --watch 轮询间隔，默认 15
  --timeout <sec>          单次 HTTP 请求超时，默认 30 (env ASSETX_TIMEOUT)
  --include-raw            同步 is_raw=1 的原始行
  --include-checkpoints    同步 task_checkpoints 扫描结果
  --watch                  轮询增量
  --full                   从 0 全量并重置 asset/checkpoint 水位
  --dry-run                只打印不 POST
`);
    process.exit(0);
  }

  const full = has(argv, '--full');
  const watermark = path.resolve(arg(argv, '--watermark', path.join(process.cwd(), '.watermark.json')));
  const deadLetterArg = arg(argv, '--dead-letter', process.env.GHOST_DEAD_LETTER || '');
  const options: CliOptions = {
    db: arg(argv, '--db', process.env.GHOST_DB || ''),
    api: normalizedApi(arg(argv, '--api', process.env.ASSETX_API || 'http://127.0.0.1:3000')),
    token: arg(argv, '--token', process.env.ASSETX_TOKEN || ''),
    source: arg(argv, '--source', process.env.ASSETX_SOURCE || 'ghost').trim(),
    vendor: arg(argv, '--vendor', process.env.ASSETX_VENDOR || '').trim(),
    watermark,
    deadLetter: path.resolve(deadLetterArg || `${watermark}.dead-letter.ndjson`),
    batch: num(argv, '--batch', 200),
    limit: num(argv, '--limit', 0),
    fromId: full ? 0 : num(argv, '--from-id', 0),
    interval: num(argv, '--interval', 15),
    timeout: num(argv, '--timeout', Number(process.env.ASSETX_TIMEOUT || 30)),
    includeRaw: has(argv, '--include-raw'),
    includeCheckpoints: has(argv, '--include-checkpoints'),
    watch: has(argv, '--watch'),
    dryRun: has(argv, '--dry-run'),
    full,
  };

  options.batch = safeInteger('--batch', options.batch, 1, 10_000);
  options.limit = safeInteger('--limit', options.limit, 0);
  options.fromId = safeInteger('--from-id', options.fromId, 0);
  options.interval = finiteNumber('--interval', options.interval, 0.1, 86_400);
  options.timeout = finiteNumber('--timeout', options.timeout, 0.1, 3_600);
  if (!options.source) throw new CliError('--source 不能为空');
  if (options.source.length > 100) throw new CliError('--source 最长 100 个字符');
  if (comparablePath(options.watermark) === comparablePath(options.deadLetter)) {
    throw new CliError('--watermark 与 --dead-letter 不能使用同一个文件');
  }
  return options;
}

export function syncIdentity(opts: CliOptions): SyncIdentity {
  const resolved = path.resolve(opts.db);
  return {
    database: fs.existsSync(resolved) ? fs.realpathSync.native(resolved) : resolved,
    api: opts.api,
    source: opts.source,
    includeRaw: opts.includeRaw,
  };
}

export function emptyWatermark(identity: SyncIdentity): Watermark {
  return {
    version: 1,
    identity,
    lastAssetId: 0,
    lastCheckpointAt: '',
    lastCheckpointId: '',
  };
}

function sameIdentity(a: SyncIdentity, b: SyncIdentity): boolean {
  return a.database === b.database
    && a.api === b.api
    && a.source === b.source
    && a.includeRaw === b.includeRaw;
}

function backupCorruptWatermark(file: string): string {
  let backup = `${file}.corrupt.bak`;
  if (fs.existsSync(backup)) {
    const stamp = new Date().toISOString().replace(/[:.]/g, '-');
    backup = `${file}.corrupt-${stamp}.bak`;
  }
  fs.copyFileSync(file, backup, fs.constants.COPYFILE_EXCL);
  return backup;
}

function parseWatermark(value: unknown): Watermark | null {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return null;
  const j = value as Record<string, unknown>;
  const identity = j.identity as Record<string, unknown> | undefined;
  if (j.version !== 1 || !identity || typeof identity !== 'object') return null;
  if (typeof identity.database !== 'string'
      || typeof identity.api !== 'string'
      || typeof identity.source !== 'string'
      || typeof identity.includeRaw !== 'boolean') return null;
  if (!Number.isSafeInteger(j.lastAssetId) || Number(j.lastAssetId) < 0
      || typeof j.lastCheckpointAt !== 'string'
      || typeof j.lastCheckpointId !== 'string') return null;
  return {
    version: 1,
    identity: {
      database: identity.database,
      api: identity.api,
      source: identity.source,
      includeRaw: identity.includeRaw,
    },
    lastAssetId: Number(j.lastAssetId),
    lastCheckpointAt: j.lastCheckpointAt,
    lastCheckpointId: j.lastCheckpointId,
  };
}

export function loadWatermark(file: string, identity: SyncIdentity): Watermark {
  if (!fs.existsSync(file)) return emptyWatermark(identity);
  let raw: unknown;
  try {
    raw = JSON.parse(fs.readFileSync(file, 'utf8'));
  } catch (error) {
    const backup = backupCorruptWatermark(file);
    throw new Error(`水位文件 JSON 损坏，已备份到 ${backup}: ${(error as Error).message}`);
  }
  const parsed = parseWatermark(raw);
  if (!parsed) {
    const legacy = raw && typeof raw === 'object' && !Array.isArray(raw)
      && 'lastAssetId' in (raw as Record<string, unknown>)
      && !('identity' in (raw as Record<string, unknown>));
    if (legacy) {
      throw new Error(`旧版水位文件缺少同步身份，拒绝复用 ${file}；确认目标后使用 --full 重建水位`);
    }
    const backup = backupCorruptWatermark(file);
    throw new Error(`水位文件结构损坏，已备份到 ${backup}`);
  }
  if (!sameIdentity(parsed.identity, identity)) {
    throw new Error(
      `水位身份不匹配，拒绝复用 ${file}\n`
      + `  文件: ${JSON.stringify(parsed.identity)}\n`
      + `  当前: ${JSON.stringify(identity)}\n`
      + '请为该同步源指定独立 --watermark，或确认后使用 --full 重建水位',
    );
  }
  return parsed;
}

export function saveWatermark(file: string, wm: Watermark) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  const temp = `${file}.${process.pid}.${randomUUID()}.tmp`;
  let fd: number | undefined;
  try {
    fd = fs.openSync(temp, 'wx', 0o600);
    fs.writeFileSync(fd, `${JSON.stringify(wm, null, 2)}\n`, 'utf8');
    fs.fsyncSync(fd);
    fs.closeSync(fd);
    fd = undefined;
    fs.renameSync(temp, file);
  } catch (error) {
    if (fd !== undefined) fs.closeSync(fd);
    try { fs.unlinkSync(temp); } catch { /* temp may not exist */ }
    throw error;
  }
}

function parseJson(s: string | null | undefined): any {
  if (!s) return null;
  try { return JSON.parse(s); } catch { return null; }
}

function str(v: any): string | null {
  if (v === null || v === undefined) return null;
  const s = String(v).trim();
  return s ? s : null;
}

function asIsoTime(v: any): string | null {
  if (v === null || v === undefined || v === '') return null;
  if (typeof v === 'number') {
    if (v < 1e9) return null; // 次数/计数，不是时间戳
    const ms = v < 1e11 ? v * 1000 : v;
    const d = new Date(ms);
    return Number.isNaN(d.getTime()) ? null : d.toISOString();
  }
  const s = String(v).trim();
  if (!s) return null;
  if (/^\d+$/.test(s)) return asIsoTime(Number(s));
  if (!/\d{4}/.test(s)) return null;
  const d = new Date(s);
  return Number.isNaN(d.getTime()) ? null : d.toISOString();
}

function hostnameOf(v: any): string | null {
  const s = str(v);
  if (!s) return null;
  if (s.includes('@') && !s.includes('://')) return s;
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(s) || (s.includes('/') && s.includes('.'))) {
    try {
      const u = new URL(/^[a-z]+:\/\//i.test(s) ? s : 'http://' + s);
      const h = (u.hostname || '').replace(/\.$/, '');
      return h || s;
    } catch { /* fallthrough */ }
  }
  return s.replace(/^\[([^\]]+)\](?::\d+)?$/, '$1');
}

function flattenGhost(d: Record<string, any>): Record<string, any> {
  const out: Record<string, any> = { ...d };
  const nested = typeof d.raw === 'string' ? parseJson(d.raw) : (d.raw && typeof d.raw === 'object' ? d.raw : null);
  if (nested && typeof nested === 'object' && !Array.isArray(nested)) {
    for (const [k, v] of Object.entries(nested as Record<string, any>)) {
      if (out[k] == null || out[k] === '') out[k] = v;
    }
    const inner = typeof nested.raw_json === 'string' ? parseJson(nested.raw_json) : nested.raw_json;
    if (inner && typeof inner === 'object' && !Array.isArray(inner)) {
      for (const [k, v] of Object.entries(inner as Record<string, any>)) {
        if (out[k] == null || out[k] === '') out[k] = v;
      }
    }
  }
  return out;
}

function looksChinese(s: string) {
  return /[\u4e00-\u9fff]/.test(s);
}

function inferType(d: Record<string, any>, host: string | null, url: string | null, ip: string | null, port: number | null): string {
  const src = String(d.source || '');
  const tags = Array.isArray(d.tags) ? d.tags.map(String) : [];
  const blob = (src + ' ' + tags.join(' ')).toLowerCase();
  if (d.type) return String(d.type);
  if ((host && host.includes('@')) || blob.includes('email') || blob.includes('邮箱')) return 'email';
  if (blob.includes('leak') || blob.includes('泄露') || blob.includes('breach') || blob.includes('combolist')) return 'leak';
  if (blob.includes('company') || blob.includes('tianyancha') || blob.includes('aiqicha') || blob.includes('工商')) {
    if (!ip && !url && !(host && host.includes('.') && !looksChinese(host))) return 'company';
  }
  if (blob.includes('cert') || blob.includes('ctlog') || blob.includes('certspotter')) return 'cert';
  if (url || port === 80 || port === 443) return 'web';
  if (port) return 'port';
  if (ip && !host) return 'ip';
  if (host && d.domain && host !== d.domain) return 'subdomain';
  if (host || d.domain) return 'domain';
  return 'other';
}

export function mapAsset(row: GhostAssetRow): Record<string, unknown> {
  let parsed: unknown;
  try {
    parsed = JSON.parse(row.data);
  } catch (error) {
    throw new Error(`data 不是有效 JSON: ${(error as Error).message}`);
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error('data 必须是 JSON 对象');
  }
  const orig = parsed as Record<string, any>;
  const d = flattenGhost(orig);

  const url = str(d.url);
  let host = hostnameOf(d.host) || hostnameOf(d.hostname);
  if (!host && url) host = hostnameOf(url);
  if (host && looksChinese(host) && !host.includes('.')) host = null;

  const ip = str(d.ip) || str(d.ip_str);
  const port = d.port != null && d.port !== '' ? Number(d.port) : null;
  const domain = str(d.domain);
  const protocol = str(d.protocol) || str(d.proto) || (url?.startsWith('https') ? 'https' : url?.startsWith('http') ? 'http' : null);
  const title = str(d.title) || str(d.web_title) || str(d.name);
  const server = str(d.server) || str(d.webserver);
  const org = str(d.org) || str(d.company) || str(d.as_org) || str(d.as_organization);
  const country = str(d.country) || str(d.country_name);
  const city = str(d.city);
  const icp = str(d.icp) || str(d.icpNo) || str(d.liscense);
  const asn = str(d.asn) || str(d.as_number);
  const tags = Array.isArray(d.tags) ? d.tags.map(String) : (d.tags ? [String(d.tags)] : []);
  const source = str(d.source) || 'ghost';

  const created = asIsoTime(d.created) || asIsoTime(d.created_at) || asIsoTime(d.first_seen) || asIsoTime(row.created_at);
  const last = asIsoTime(d.last_seen) || asIsoTime(d.updated_at) || asIsoTime(d.update_time) || created;

  const extra: Record<string, unknown> = {};
  if (d.credit_code) extra.credit_code = d.credit_code;
  if (d.status && typeof d.status === 'string' && /[\u4e00-\u9fff]/.test(d.status)) extra.company_status = d.status;
  if (d.pid) extra.pid = d.pid;
  if (d.handle) extra.handle = d.handle;
  if (d.nameservers) extra.nameservers = d.nameservers;
  if (d.os) extra.os = d.os;
  if (d.isp) extra.isp = d.isp;
  if (d.banner) extra.banner = d.banner;
  if (typeof d.update_time === 'number' || (typeof d.update_time === 'string' && /^\d+$/.test(d.update_time))) {
    extra.update_count = d.update_time;
  }

  return {
    type: inferType(d, host, url, ip, port),
    host,
    domain,
    ip,
    port: port != null && !Number.isNaN(port) ? port : null,
    protocol,
    url,
    title,
    status_code: d.status_code ?? d.status ?? d.code ?? null,
    body_size: d.body_size ?? d.size ?? d.length ?? null,
    server,
    frameworks: d.frameworks || d.fingerprints || d.tech || d.components || d.component || null,
    org,
    country,
    city,
    asn,
    icp,
    tags,
    source,
    first_seen: created,
    last_seen: last,
    extra: Object.keys(extra).length ? extra : null,
    raw: orig,
  };
}

function openGhost(dbPath: string): DatabaseSync {
  if (!dbPath) {
    throw new CliError('请指定 --db <sessions.db> 或环境变量 GHOST_DB');
  }
  const resolved = path.resolve(dbPath);
  if (!fs.existsSync(resolved)) {
    throw new CliError(`找不到 Ghost 数据库: ${resolved}`);
  }
  const db = new DatabaseSync(resolved, { readOnly: true });
  db.exec('PRAGMA query_only = ON;');
  return db;
}

function parseRetryAfter(value: string | null): number | undefined {
  if (!value) return undefined;
  const seconds = Number(value);
  if (Number.isFinite(seconds) && seconds >= 0) return seconds * 1000;
  const at = Date.parse(value);
  if (Number.isNaN(at)) return undefined;
  return Math.max(0, at - Date.now());
}

async function fetchTextWithTimeout(
  url: string,
  init: RequestInit,
  timeoutSeconds: number,
  shutdownSignal?: AbortSignal,
): Promise<{ response: Response; text: string }> {
  if (shutdownSignal?.aborted) throw new ShutdownError();
  const controller = new AbortController();
  let timedOut = false;
  const timer = setTimeout(() => {
    timedOut = true;
    controller.abort();
  }, timeoutSeconds * 1000);
  timer.unref?.();
  const onShutdown = () => controller.abort();
  shutdownSignal?.addEventListener('abort', onShutdown, { once: true });
  try {
    const response = await fetch(url, { ...init, signal: controller.signal });
    const text = await response.text();
    return { response, text };
  } catch (error) {
    if (shutdownSignal?.aborted) throw new ShutdownError();
    const prefix = timedOut ? `请求超时 (${timeoutSeconds}s)` : '网络请求失败';
    throw new RetryableRequestError(`${prefix}: ${(error as Error).message}`, { cause: error });
  } finally {
    clearTimeout(timer);
    shutdownSignal?.removeEventListener('abort', onShutdown);
  }
}

export async function postIngest(
  opts: CliOptions,
  body: unknown,
  shutdownSignal?: AbortSignal,
): Promise<{ inserted: number; updated: number; total: number }> {
  if (opts.dryRun) {
    const n = Array.isArray((body as any).assets) ? (body as any).assets.length : 0;
    return { inserted: n, updated: 0, total: n };
  }
  if (!opts.token) {
    throw new Error('缺少 --token / ASSETX_TOKEN');
  }
  const { response: res, text } = await fetchTextWithTimeout(opts.api + '/api/v1/ingest', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${opts.token}`,
    },
    body: JSON.stringify(body),
  }, opts.timeout, shutdownSignal);
  let data: any = null;
  try { data = text ? JSON.parse(text) : null; } catch { /* ignore */ }
  if (!res.ok) {
    throw new HttpResponseError(
      `ingest ${res.status}: ${(data && (data.error || data.message)) || text.slice(0, 200)}`,
      res.status,
      parseRetryAfter(res.headers.get('retry-after')),
    );
  }
  return {
    inserted: Number(data?.inserted) || 0,
    updated: Number(data?.updated) || 0,
    total: Number(data?.total) || 0,
  };
}

export function isRetryableError(error: unknown): boolean {
  return (error instanceof RetryableRequestError)
    || (error instanceof HttpResponseError && error.retryable);
}

export async function withRetry<T>(
  fn: () => Promise<T>,
  times = 4,
  shutdownSignal?: AbortSignal,
  waitFn: (ms: number, signal?: AbortSignal) => Promise<void> = sleep,
): Promise<T> {
  let last: unknown;
  for (let i = 0; i < times; i++) {
    if (shutdownSignal?.aborted) throw new ShutdownError();
    try { return await fn(); } catch (e) {
      last = e;
      if (!isRetryableError(e) || i === times - 1) throw e;
      const retryAfter = e instanceof HttpResponseError ? e.retryAfterMs : undefined;
      const wait = Math.min(60_000, Math.max(retryAfter || 0, 400 * 2 ** i));
      console.warn(`  重试 ${i + 1}/${times - 1}  ${(e as Error).message}  ${wait}ms`);
      await waitFn(wait, shutdownSignal);
    }
  }
  throw last;
}

function sleep(ms: number, signal?: AbortSignal): Promise<void> {
  if (signal?.aborted) return Promise.reject(new ShutdownError());
  return new Promise((resolve, reject) => {
    const timer = setTimeout(done, ms);
    function done() {
      signal?.removeEventListener('abort', aborted);
      resolve();
    }
    function aborted() {
      clearTimeout(timer);
      reject(new ShutdownError());
    }
    signal?.addEventListener('abort', aborted, { once: true });
  });
}

function appendDeadLetter(
  opts: CliOptions,
  identity: SyncIdentity,
  kind: 'asset' | 'checkpoint',
  cursor: Record<string, unknown>,
  reason: string,
  row: unknown,
) {
  fs.mkdirSync(path.dirname(opts.deadLetter), { recursive: true });
  const record = {
    version: 1,
    recordedAt: new Date().toISOString(),
    identity,
    kind,
    cursor,
    reason,
    row,
  };
  const fd = fs.openSync(opts.deadLetter, 'a', 0o600);
  try {
    fs.writeSync(fd, `${JSON.stringify(record)}\n`, undefined, 'utf8');
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
}

function sessionTask(s: GhostSession): IngestTask {
  return {
    ext_id: `ghost-session:${s.id}`,
    name: s.name || s.query || `session-${s.id}`,
    targets: s.targets || s.query || '',
    node: 'ghost',
    status: 'done',
    progress: 100,
    found: s.asset_count ?? undefined,
    raw: { session_id: s.id, created_at: s.created_at },
  };
}

function loadSessions(db: DatabaseSync, ids: number[]): Map<number, GhostSession> {
  const uniq = [...new Set(ids.filter((n) => n > 0))];
  const map = new Map<number, GhostSession>();
  if (!uniq.length) return map;
  const ph = uniq.map(() => '?').join(',');
  const rows = db.prepare(
    `SELECT id, name, query, targets, asset_count, created_at FROM sessions WHERE id IN (${ph})`,
  ).all(...uniq) as GhostSession[];
  for (const r of rows) map.set(Number(r.id), r);
  return map;
}

function fetchAssetBatch(db: DatabaseSync, afterId: number, opts: CliOptions, remain: number): GhostAssetRow[] {
  const n = Math.min(opts.batch, remain);
  const sql = opts.includeRaw
    ? `SELECT id, session_id, data, created_at, is_raw FROM assets WHERE id > ? ORDER BY id LIMIT ?`
    : `SELECT id, session_id, data, created_at, is_raw FROM assets WHERE id > ? AND is_raw = 0 ORDER BY id LIMIT ?`;
  return db.prepare(sql).all(afterId, n) as GhostAssetRow[];
}

async function syncAssets(
  db: DatabaseSync,
  opts: CliOptions,
  wm: Watermark,
  shutdownSignal?: AbortSignal,
): Promise<{ sent: number; lastId: number }> {
  let lastId = wm.lastAssetId;
  let sent = 0;
  const budget = opts.limit > 0 ? opts.limit : Number.POSITIVE_INFINITY;

  while (sent < budget) {
    if (shutdownSignal?.aborted) throw new ShutdownError();
    const rows = fetchAssetBatch(db, lastId, opts, budget - sent);
    if (!rows.length) break;

    const mapped: { row: GhostAssetRow; asset: Record<string, unknown> }[] = [];
    let invalid: { row: GhostAssetRow; reason: string } | undefined;
    for (const row of rows) {
      try {
        mapped.push({ row, asset: mapAsset(row) });
      } catch (error) {
        invalid = { row, reason: (error as Error).message };
        break;
      }
    }

    const sessions = loadSessions(db, mapped.map((x) => Number(x.row.session_id)));
    const groups = new Map<number, typeof mapped>();
    for (const item of mapped) {
      const sid = Number(item.row.session_id) || 0;
      const g = groups.get(sid) || [];
      g.push(item);
      groups.set(sid, g);
    }

    for (const [sid, items] of groups) {
      if (shutdownSignal?.aborted) throw new ShutdownError();
      const sess = sessions.get(sid);
      const body = {
        source: opts.source,
        ...(opts.vendor ? { vendor: opts.vendor } : {}),
        ...(sess ? { task: sessionTask(sess) } : {}),
        assets: items.map((x) => x.asset),
      };
      const r = await withRetry(
        () => postIngest(opts, body, shutdownSignal),
        4,
        shutdownSignal,
      );
      sent += items.length;
      console.log(
        `  session ${sid || '-'}  ${items.length} 条  inserted=${r.inserted} updated=${r.updated}` +
        (opts.dryRun ? '  [dry-run]' : ''),
      );
    }

    if (mapped.length) {
      const batchMax = Math.max(...mapped.map((item) => Number(item.row.id)));
      lastId = Math.max(lastId, batchMax);
      wm.lastAssetId = lastId;
      if (!opts.dryRun) saveWatermark(opts.watermark, wm);
    }

    if (invalid) {
      appendDeadLetter(
        opts,
        wm.identity,
        'asset',
        { id: Number(invalid.row.id), sessionId: Number(invalid.row.session_id) },
        invalid.reason,
        invalid.row,
      );
      throw new DataBarrierError(
        `资产 id=${invalid.row.id} 无法解析，已写入 ${opts.deadLetter}；水位停留在 ${lastId}，修复源数据后可直接重跑`,
      );
    }
  }

  return { sent, lastId };
}

function parseJsonObject(value: string, field: string): Record<string, any> {
  if (!value || !value.trim()) return {};
  let parsed: unknown;
  try {
    parsed = JSON.parse(value);
  } catch (error) {
    throw new Error(`${field} 不是有效 JSON: ${(error as Error).message}`);
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error(`${field} 必须是 JSON 对象`);
  }
  return parsed as Record<string, any>;
}

function checkpointAssets(
  row: CheckpointRow,
  req: Record<string, any>,
  stages: Record<string, any>,
): Record<string, unknown>[] {
  const kind = String(req.kind || 'checkpoint');
  const out: Record<string, unknown>[] = [];
  for (const [stage, st] of Object.entries(stages as Record<string, any>)) {
    const results = st?.progress?.results || st?.results || [];
    if (!Array.isArray(results)) continue;
    for (const r of results) {
      if (!r || typeof r !== 'object') continue;
      out.push({
        type: 'port',
        ip: r.ip || r.target || null,
        host: r.host || r.ip || r.target || null,
        port: r.port ?? null,
        protocol: r.protocol || r.transport || 'tcp',
        title: r.banner || r.service || `${r.ip || r.target}:${r.port}`,
        source: `ghost-${kind}`,
        tags: ['checkpoint', kind, stage, r.state].filter(Boolean),
        risk: r.state === 'open' ? 'low' : 'info',
        extra: { state: r.state, latency_ms: r.latency_ms, checkpoint_id: row.id },
        raw: r,
      });
    }
  }
  return out;
}

export function fetchCheckpointBatch(db: DatabaseSync, wm: Watermark, limit: number): CheckpointRow[] {
  const cursorExpr = `COALESCE(NULLIF(updated_at, ''), NULLIF(created_at, ''), '')`;
  const select = `SELECT CAST(id AS TEXT) AS id, request, status, stage_states, created_at, updated_at,
      ${cursorExpr} AS cursor_at
    FROM task_checkpoints`;
  const order = `ORDER BY cursor_at COLLATE BINARY, CAST(id AS TEXT) COLLATE BINARY LIMIT ?`;
  if (!wm.lastCheckpointAt && !wm.lastCheckpointId) {
    return db.prepare(`${select} ${order}`).all(limit) as CheckpointRow[];
  }
  return db.prepare(
    `${select}
     WHERE ((${cursorExpr}) COLLATE BINARY > ?)
        OR ((${cursorExpr}) COLLATE BINARY = ? AND CAST(id AS TEXT) COLLATE BINARY > ?)
     ${order}`,
  ).all(wm.lastCheckpointAt, wm.lastCheckpointAt, wm.lastCheckpointId, limit) as CheckpointRow[];
}

async function syncCheckpoints(
  db: DatabaseSync,
  opts: CliOptions,
  wm: Watermark,
  shutdownSignal?: AbortSignal,
): Promise<number> {
  if (!opts.includeCheckpoints) return 0;
  const tables = db.prepare(`SELECT name FROM sqlite_master WHERE type='table' AND name='task_checkpoints'`).get() as { name?: string } | undefined;
  if (!tables?.name) return 0;

  let sent = 0;
  for (;;) {
    if (shutdownSignal?.aborted) throw new ShutdownError();
    const rows = fetchCheckpointBatch(db, wm, opts.batch);
    if (!rows.length) break;

    for (const row of rows) {
      if (shutdownSignal?.aborted) throw new ShutdownError();
      let req: Record<string, any>;
      let stages: Record<string, any>;
      let assets: Record<string, unknown>[];
      try {
        if (!row.id) throw new Error('id 不能为空');
        req = parseJsonObject(String(row.request || ''), 'request');
        stages = parseJsonObject(String(row.stage_states || ''), 'stage_states');
        assets = checkpointAssets(row, req, stages);
      } catch (error) {
        const reason = (error as Error).message;
        appendDeadLetter(
          opts,
          wm.identity,
          'checkpoint',
          { updatedAt: row.cursor_at, id: row.id },
          reason,
          row,
        );
        throw new DataBarrierError(
          `checkpoint ${row.id || '(空 id)'} 无法解析，已写入 ${opts.deadLetter}；checkpoint 水位未推进，修复源数据后可直接重跑`,
        );
      }

      if (assets.length) {
        const targets = req.request?.targets;
        const task: IngestTask = {
          ext_id: `ckpt:${row.id}`,
          name: String(req.kind || 'checkpoint'),
          targets: Array.isArray(targets) ? targets.join(',') : String(targets || ''),
          node: 'ghost',
          status: row.status || 'done',
          progress: 100,
          found: assets.length,
          raw: { request: req, updated_at: row.updated_at },
        };
        await withRetry(
          () => postIngest(opts, {
            source: opts.source,
            ...(opts.vendor ? { vendor: opts.vendor } : {}),
            task,
            assets,
          }, shutdownSignal),
          4,
          shutdownSignal,
        );
        sent += assets.length;
      }

      wm.lastCheckpointAt = String(row.cursor_at || '');
      wm.lastCheckpointId = row.id;
      if (!opts.dryRun) saveWatermark(opts.watermark, wm);
      console.log(`  checkpoint ${row.id}  ${assets.length} 条  updated_at=${wm.lastCheckpointAt}`);
    }
  }
  return sent;
}

async function tick(db: DatabaseSync, opts: CliOptions, wm: Watermark, shutdownSignal?: AbortSignal) {
  const started = Date.now();
  const a = await syncAssets(db, opts, wm, shutdownSignal);
  wm.lastAssetId = a.lastId;
  const c = await syncCheckpoints(db, opts, wm, shutdownSignal);
  const ms = Date.now() - started;
  console.log(
    `同步完成  assets=${a.sent} checkpoints=${c} watermark=${wm.lastAssetId}` +
    (wm.lastCheckpointId ? ` ckpt=${wm.lastCheckpointAt}/${wm.lastCheckpointId.slice(0, 8)}` : '') +
    ` ${ms}ms`,
  );
}

export async function main(argv = process.argv.slice(2)) {
  const opts = parseCli(argv);
  if (!opts.db) {
    // 常见默认路径：与仓库同级的 agent_ai/data/sessions.db，或环境变量
    const guess = [
      process.env.GHOST_DB,
      path.resolve(__dirname, '../../../../agent_ai/data/sessions.db'),
      path.resolve(process.cwd(), 'sessions.db'),
    ].filter(Boolean) as string[];
    opts.db = guess.find((p) => fs.existsSync(p)) || '';
  }

  // 在读取或重置水位前先确认源库可打开，避免错误参数破坏有效水位。
  const probe = openGhost(opts.db);
  probe.close();
  opts.db = fs.realpathSync.native(path.resolve(opts.db));
  const identity = syncIdentity(opts);

  console.log(`Ghost DB  ${opts.db || '(未指定)'}`);
  console.log(`AssetX    ${opts.api}  source=${opts.source}${opts.dryRun ? '  dry-run' : ''}`);

  const wm = opts.full ? emptyWatermark(identity) : loadWatermark(opts.watermark, identity);
  if (opts.full && !opts.dryRun) saveWatermark(opts.watermark, wm);
  if (!opts.full && opts.fromId > 0) {
    wm.lastAssetId = opts.fromId;
    if (!opts.dryRun) saveWatermark(opts.watermark, wm);
  }
  console.log(`水位      assets.id > ${wm.lastAssetId}  (${opts.watermark})`);
  if (wm.lastCheckpointId) {
    console.log(`          checkpoints updated_at/id > ${wm.lastCheckpointAt} / ${wm.lastCheckpointId}`);
  }

  const shutdown = new AbortController();
  const onSignal = (signal: NodeJS.Signals) => {
    if (shutdown.signal.aborted) {
      console.error(`再次收到 ${signal}，立即退出`);
      process.exit(130);
    }
    console.log(`收到 ${signal}，正在安全退出…`);
    shutdown.abort();
  };
  const onSigint = () => onSignal('SIGINT');
  const onSigterm = () => onSignal('SIGTERM');
  process.on('SIGINT', onSigint);
  process.on('SIGTERM', onSigterm);

  const loop = async () => {
    const db = openGhost(opts.db);
    try {
      await tick(db, opts, wm, shutdown.signal);
    } finally {
      db.close();
    }
  };

  try {
    if (!opts.watch) {
      await loop();
      return;
    }

    console.log(`watch 每 ${opts.interval}s 轮询…`);
    let first = true;
    while (!shutdown.signal.aborted) {
      if (!first) await sleep(opts.interval * 1000, shutdown.signal);
      first = false;
      try {
        await loop();
      } catch (error) {
        if (error instanceof ShutdownError) break;
        if (!isRetryableError(error)) throw error;
        console.error('本轮网络请求失败，下轮继续:', (error as Error).message);
      }
    }
  } catch (error) {
    if (!(error instanceof ShutdownError)) throw error;
  } finally {
    process.off('SIGINT', onSigint);
    process.off('SIGTERM', onSigterm);
  }
}

const isDirectRun = process.argv[1]
  && path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));
if (isDirectRun) {
  main().catch((error) => {
    console.error((error as Error).stack || (error as Error).message || error);
    process.exitCode = error instanceof CliError ? 2 : 1;
  });
}
