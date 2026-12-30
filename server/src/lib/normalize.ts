import crypto from 'node:crypto';
import { isIP } from 'node:net';
import { domainToASCII } from 'node:url';
import { scopeDomain } from './scopeDomain';

// 常见二级后缀，用于从 host 提取注册根域
const SECOND_LEVEL = new Set([
  'com.cn',
  'net.cn',
  'org.cn',
  'gov.cn',
  'edu.cn',
  'ac.cn',
  'mil.cn',
  'com.hk',
  'com.tw',
  'com.mo',
  'co.uk',
  'org.uk',
  'co.jp',
  'co.kr',
  'com.sg',
  'com.au',
  'co.in',
]);

const RISKY_PORTS = new Set([
  21, 22, 23, 135, 139, 445, 1433, 1521, 2375, 2379, 3306, 3389, 5432, 5900, 6379, 7001, 9000, 9200,
  11211, 27017, 50070,
]);
const SENSITIVE_TAG =
  /(secret|leak|vuln|takeover|exposed|backup|\.git|\.env|swagger|actuator|phpinfo|unauth|weak|default.?pass|api.?key|jwt|password)/i;
const ADMIN_TITLE =
  /(管理|后台|admin|login|登录|console|dashboard|运维|jenkins|grafana|kibana|测试环境)/i;
const RISK_LEVELS = ['info', 'low', 'medium', 'high', 'critical'];
const ASSET_TYPES = new Set([
  'web',
  'domain',
  'subdomain',
  'ip',
  'port',
  'service',
  'cert',
  'company',
  'email',
  'leak',
  'other',
 'app', 'miniapp', 'wechat',
]);
const COMPANY_SRC =
  /(tianyancha|aiqicha|qcc|qichacha|beian|company_structure|工商|企业|opencorporates)/i;
const LEAK_SRC = /(0zone|zerozone-email|leak|breach|combolist|stealer|credential|泄露|撞库)/i;
const CERT_SRC = /(certspotter|ctlog|crt\.sh|censys.?cert|certificate)/i;
const EMAIL_SRC = /(email|邮箱|mail)/i;

export interface NormalizedAsset {
  type: string;
  dedup_key: string;
  legacy_dedup_key?: string;
  host: string | null;
  domain: string | null;
  ip: string | null;
  port: number | null;
  protocol: string | null;
  url: string | null;
  title: string | null;
  status_code: number | null;
  body_size: number | null;
  server: string | null;
  frameworks: string[] | null;
  cname: string | null;
  cert: any | null;
  org: string | null;
  country: string | null;
  province: string | null;
  city: string | null;
  asn: string | null;
  icp: string | null;
  risk: string;
  tags: string[] | null;
  source: string;
  first_seen: string | null;
  last_seen: string | null;
  extra: Record<string, any> | null;
  raw: any;
}

const STD_KEYS = new Set([
  'type',
  'host',
  'hostname',
  'domain',
  'ip',
  'ips',
  'port',
  'ports',
  'protocol',
  'proto',
  'url',
  'title',
  'name',
  'status_code',
  'status',
  'code',
  'body_size',
  'size',
  'length',
  'server',
  'webserver',
  'frameworks',
  'fingerprints',
  'tech',
  'components',
  'component',
  'cname',
  'cert',
  'certificate',
  'org',
  'organization',
  'company',
  'as_org',
  'as_organization',
  'country',
  'country_name',
  'province',
  'region',
  'city',
  'asn',
  'as_number',
  'icp',
  'icpNo',
  'liscense',
  'risk',
  'severity',
  'tags',
  'tag',
  'source',
  'vendor',
  'scope',
  'first_seen',
  'last_seen',
  'created',
  'created_at',
  'updated_at',
  'update_time',
  'extra',
  'raw',
  'raw_json',
  'task_id',
  'vendor_id',
  'scope_id',
  'ip_str',
  'web_title',
  'header',
  'headers',
  'banner',
  'product',
  'os',
  'isp',
  'transport',
  'http',
  'body',
  'method',
  'app',
  'version',
  'credit_code',
  'pid',
]);

function parseMaybeJson(v: any): any {
  if (typeof v !== 'string') return v;
  const s = v.trim();
  if (!s || (s[0] !== '{' && s[0] !== '[' && s[0] !== '"')) return v;
  try {
    return JSON.parse(s);
  } catch {
    return v;
  }
}

function flatten(input: Record<string, any>): Record<string, any> {
  const out: Record<string, any> = { ...input };
  const layers: any[] = [];
  const nested = parseMaybeJson(input.raw);
  if (nested && typeof nested === 'object' && !Array.isArray(nested)) layers.push(nested);
  const rawJson = parseMaybeJson(input.raw_json ?? nested?.raw_json);
  if (rawJson && typeof rawJson === 'object' && !Array.isArray(rawJson)) layers.push(rawJson);
  // HunterX / FOFA 常见把探测结果塞在 http / info / data 里
  for (const k of ['http', 'info', 'data', 'asset', 'result']) {
    const v = parseMaybeJson(input[k] ?? nested?.[k]);
    if (v && typeof v === 'object' && !Array.isArray(v)) layers.push(v);
  }
  for (const layer of layers) {
    for (const [k, v] of Object.entries(layer as Record<string, any>)) {
      if (out[k] == null || out[k] === '') out[k] = v;
    }
  }
  return out;
}

function s(v: any, max = 16_384): string | null {
  if (v === null || v === undefined) return null;
  if (typeof v === 'object') return null;
  const t = String(v).trim();
  return t ? t.slice(0, max) : null;
}

function looksChinese(v: string) {
  return /[\u4e00-\u9fff]/.test(v);
}

function asIsoTime(v: any): string | null {
  if (v === null || v === undefined || v === '') return null;
  if (typeof v === 'number') {
    if (!Number.isFinite(v) || v < 1e9) return null; // 次数/计数不是时间
    const ms = v < 1e12 ? v * 1000 : v;
    const d = new Date(ms);
    return Number.isNaN(d.getTime()) ? null : d.toISOString();
  }
  const t = String(v).trim();
  if (!t) return null;
  if (/^\d+(\.\d+)?$/.test(t)) return asIsoTime(Number(t));
  if (!/\d{4}/.test(t)) return null;
  // 纯日期 YYYY-MM-DD
  if (/^\d{4}-\d{2}-\d{2}$/.test(t)) {
    const d = new Date(t + 'T00:00:00Z');
    return Number.isNaN(d.getTime()) ? null : d.toISOString();
  }
  const d = new Date(t);
  return Number.isNaN(d.getTime()) ? null : d.toISOString();
}

function pickTime(obj: Record<string, any>, keys: string[]): string | null {
  for (const k of keys) {
    const t = asIsoTime(obj[k]);
    if (t) return t;
  }
  return null;
}

function n(v: any): number | null {
  if (v === null || v === undefined || v === '') return null;
  const x = Number(v);
  return Number.isFinite(x) ? x : null;
}

function arr(v: any, maxItems = 128, maxLength = 512): string[] | null {
  if (!v) return null;
  if (Array.isArray(v)) {
    const a = v
      .slice(0, maxItems)
      .map((x) => {
        if (x == null) return '';
        if (typeof x === 'string') return x;
        if (typeof x === 'object')
          return (
            s((x as any).name || (x as any).product || (x as any).value || (x as any).app) || ''
          );
        return String(x);
      })
      .map((x) => x.trim().slice(0, maxLength))
      .filter(Boolean);
    return a.length ? [...new Set(a)] : null;
  }
  if (typeof v === 'string') {
    const parsed = parseMaybeJson(v);
    if (parsed !== v) return arr(parsed, maxItems, maxLength);
    const a = v
      .split(/[,;|]/)
      .slice(0, maxItems)
      .map((x) => x.trim().slice(0, maxLength))
      .filter(Boolean);
    return a.length ? a : null;
  }
  return null;
}

function extractHost(raw: string | null): string | null {
  if (!raw) return null;
  let h = raw.trim().toLowerCase();
  if (!h) return null;
  if (h.includes('@') && !h.includes('://')) return h; // email
  if (looksChinese(h) && !h.includes('.')) return null;

  const bracketed = /^\[([^\]]+)\](?::\d+)?$/.exec(h);
  if (bracketed) return isIP(bracketed[1]) ? bracketed[1] : null;
  if (isIP(h)) return h;

  if (h.includes('://') || (h.includes('/') && h.includes('.'))) {
    try {
      const u = new URL(/^[a-z]+:\/\//i.test(h) ? h : 'http://' + h);
      h = u.hostname || h;
    } catch {
      /* keep */
    }
  } else if (h.includes(':')) {
    try {
      const u = new URL('http://' + h);
      if (u.hostname) h = u.hostname;
    } catch {
      /* keep */
    }
  }
  h = h.replace(/\.$/, '');
  if ((h.match(/:/g) || []).length === 1) h = h.replace(/:\d+$/, '');
  if (isIP(h)) return h.slice(0, 64);
  const ascii = domainToASCII(h);
  return (ascii || h || '').slice(0, 512) || null;
}

function extractUrl(obj: Record<string, any>): string | null {
  const direct = s(obj.url, 4096);
  const raw =
    direct ||
    (() => {
      const hostish = s(obj.host) || s(obj.hostname);
      return hostish && /^https?:\/\//i.test(hostish) ? hostish : null;
    })();
  if (!raw) return null;
  try {
    const u = new URL(raw);
    if (!/^https?:$/i.test(u.protocol)) return raw;
    u.protocol = u.protocol.toLowerCase();
    u.hostname = domainToASCII(u.hostname.toLowerCase()) || u.hostname.toLowerCase();
    u.hash = '';
    if (
      (u.protocol === 'http:' && u.port === '80') ||
      (u.protocol === 'https:' && u.port === '443')
    ) {
      u.port = '';
    }
    return u.toString().slice(0, 4096);
  } catch {
    return raw.slice(0, 4096);
  }
}

function rootDomain(host: string | null): string | null {
  host = scopeDomain(host);
  if (!host) return null;
  const parts = host.split('.').filter(Boolean);
  if (parts.length < 2) return null;
  const last2 = parts.slice(-2).join('.');
  const last3 = parts.slice(-3).join('.');
  if (SECOND_LEVEL.has(last2) && parts.length >= 3) return last3;
  return last2;
}

export function mobileTypeOf(obj: Record<string, any>): string | null {
  for (const value of [obj.type, obj.asset_type, obj.extra?.asset_type]) {
    if (['app', 'miniapp', 'wechat'].includes(value)) return value;
  }
  const label = String(obj.app_type || obj.extra?.app_type || '');
  if (/小程序|miniapp/i.test(label)) return 'miniapp';
  if (/公众号|wechat/i.test(label)) return 'wechat';
  if (/zerozone-apk/i.test(String(obj.source || obj.extra?.collector_source || ''))) return 'app';
  return null;
}

function mobileIdentity(a: Omit<NormalizedAsset, 'dedup_key' | 'legacy_dedup_key'>): string {
  const info = { ...flatten(a.raw || {}), ...(a.extra || {}) };
  for (const key of ['appid','app_id','package_name','bundle_id','original_id','wechat_id','wechat_fakeid','provider_id']) {
    const value = s(info[key]);
    if (value) return `mobile:${a.type}:${key}:${value}`;
  }
  if (s(info.mobile_identity)) return String(info.mobile_identity);
  const name = s(info.name) || a.title || '';
  const value = [a.org || '', info.app_type || '', name, info.app_url || info.store_url || info.download_url || ''].join('\x00').toLowerCase();
  return `mobile:${a.type}:name:${crypto.createHash('sha256').update(value).digest('hex')}`;
}

function guessType(
  obj: Record<string, any>,
  host: string | null,
  url: string | null,
  ip: string | null,
  port: number | null,
  tags: string[],
): string {
  const mobile = mobileTypeOf(obj);
  if (mobile) return mobile;
  const given = s(obj.type);
  if (given && ASSET_TYPES.has(given.toLowerCase())) return given.toLowerCase();
  const src = (s(obj.source) || '') + ' ' + tags.join(' ');
  if ((host && host.includes('@')) || EMAIL_SRC.test(src)) return 'email';
  if (LEAK_SRC.test(src)) return 'leak';
  if (CERT_SRC.test(src)) return 'cert';
  if (COMPANY_SRC.test(src)) {
    const looksHost = !!(host && host.includes('.') && !looksChinese(host));
    if (!ip && !url && !looksHost) return 'company';
  }
  if (url || (port && (port === 80 || port === 443 || port === 8080 || port === 8443)))
    return 'web';
  if (port) return 'port';
  if (ip && (!host || host === ip)) return 'ip';
  if (host && obj.domain && host !== String(obj.domain).toLowerCase()) return 'subdomain';
  if (host || obj.domain) return 'domain';
  return 'other';
}

function guessRisk(
  obj: Record<string, any>,
  port: number | null,
  tags: string[],
  title: string | null,
): string {
  const given = s(obj.risk) || s(obj.severity);
  if (given && RISK_LEVELS.includes(given.toLowerCase())) return given.toLowerCase();
  const blob = (tags.join(' ') + ' ' + (title || '') + ' ' + (s(obj.source) || '')).toLowerCase();
  // Keywords identify candidates; an explicit reporter or manual review supplies high risk.
  if (SENSITIVE_TAG.test(blob) || /泄露|撞库|takeover/.test(blob)) return 'medium';
  if (port && RISKY_PORTS.has(port)) return 'medium';
  if (title && ADMIN_TITLE.test(title)) return 'low';
  return 'info';
}

function extraOf(obj: Record<string, any>): Record<string, any> | null {
  const extra: Record<string, any> = {
    ...(obj.extra && typeof obj.extra === 'object' ? obj.extra : {}),
  };
  for (const [k, v] of Object.entries(obj)) {
    if (STD_KEYS.has(k) || v == null || v === '') continue;
    if (extra[k] == null) extra[k] = v;
  }
  if (obj.credit_code) extra.credit_code = obj.credit_code;
  if (obj.pid) extra.pid = obj.pid;
  if (typeof obj.status === 'string' && looksChinese(obj.status)) extra.company_status = obj.status;
  if (
    typeof obj.update_time === 'number' ||
    (typeof obj.update_time === 'string' && /^\d+$/.test(obj.update_time))
  ) {
    extra.update_count = obj.update_time;
  }
  if (obj.os) extra.os = obj.os;
  if (obj.isp) extra.isp = obj.isp;
  if (obj.banner) extra.banner = obj.banner;
  if (obj.product) extra.product = obj.product;
  if (obj.header || obj.headers) extra.headers = obj.header || obj.headers;
  return Object.keys(extra).length ? extra : null;
}

export function normalizeAsset(input: any, defaultSource = 'unknown'): NormalizedAsset {
  const rawIn = input && typeof input === 'object' ? input : {};
  const obj = flatten(rawIn);

  const mobile = mobileTypeOf(obj);
  const url = mobile ? null : extractUrl(obj);
  let host = mobile ? null : extractHost(s(obj.host) || s(obj.hostname));
  if (!host && url) host = extractHost(url);
  const explicitDomain = mobile ? null : extractHost(s(obj.domain));
  const domain = rootDomain(explicitDomain || host);
  const explicitIp = extractHost(s(obj.ip) || s(obj.ip_str));
  const ip = explicitIp && isIP(explicitIp) ? explicitIp : host && isIP(host) ? host : null;
  const rawHost = s(obj.host) || s(obj.hostname);
  let port = n(obj.port ?? (Array.isArray(obj.ports) ? obj.ports[0] : portFromHost(rawHost)));
  if (port !== null && (!Number.isInteger(port) || port < 1 || port > 65535)) port = null;
  let protocol = s(obj.protocol) || s(obj.proto) || s(obj.transport);
  if (!protocol && url) {
    try {
      protocol = new URL(url).protocol.replace(':', '') || null;
    } catch {
      /* ignore */
    }
  }
  if (!protocol && (s(obj.host) || '').startsWith('https://')) protocol = 'https';
  if (!protocol && (s(obj.host) || '').startsWith('http://')) protocol = 'http';
  protocol = protocol?.toLowerCase() || null;
  if (port === null && url) {
    try {
      const u = new URL(url);
      port = u.port
        ? Number(u.port)
        : u.protocol === 'https:'
          ? 443
          : u.protocol === 'http:'
            ? 80
            : null;
    } catch {
      /* ignore */
    }
  }

  let title = s(obj.title, 2048) || s(obj.web_title, 2048) || s(obj.name, 2048);
  // 含 U+FFFD 替换字符的 title 是编码坏掉的产物（GBK/UTF-8 误解码），一律丢弃为 null：
  // 修复版 Ghost 已不再产生乱码；此处兜底挡住 auto_push 回放旧 sessions.db 里的乱码 title，
  // 避免其 COALESCE 覆盖掉已修复的正确 title。正常 title 不含 U+FFFD，零副作用。
  if (title && title.includes('�')) title = null;
  const server = s(obj.server, 1024) || s(obj.webserver, 1024) || s(obj.product, 1024);
  const frameworks =
    arr(obj.frameworks) ||
    arr(obj.fingerprints) ||
    arr(obj.tech) ||
    arr(obj.components) ||
    arr(obj.component) ||
    arr(obj.app);
  const tags = arr(obj.tags, 64) || arr(obj.tag, 64) || [];
  const source = (s(obj.source, 64) || defaultSource.slice(0, 64) || 'unknown').toLowerCase();
  const org =
    s(obj.org, 1024) ||
    s(obj.organization, 1024) ||
    s(obj.company, 1024) ||
    s(obj.as_org, 1024) ||
    s(obj.as_organization, 1024);
  const country = s(obj.country, 128) || s(obj.country_name, 128);
  const province = s(obj.province, 128) || s(obj.region, 128);
  const city = s(obj.city, 128);
  const asn = s(obj.asn, 64) || s(obj.as_number, 64);
  const icp = s(obj.icp, 256) || s(obj.icpNo, 256) || s(obj.liscense, 256);
  const type = guessType(obj, host, url, ip, port, tags);
  const risk = guessRisk(obj, port, tags, title);

  const first = pickTime(obj, ['first_seen', 'created', 'created_at', 'time']);
  // update_time 在 Ghost 里经常是计数或 YYYY-MM-DD，asIsoTime 会过滤纯数字计数
  const last = pickTime(obj, ['last_seen', 'updated_at', 'update_time']) || first;

  const extra = extraOf(obj);
  if (mobile && extra && obj.url) extra.app_url ??= obj.url;

  const base = {
    type,
    host,
    domain,
    ip: mobile ? null : ip,
    port: mobile ? null : port,
    protocol: mobile ? null : protocol,
    url,
    title,
    status_code: validStatusCode(
      obj.status_code ?? (typeof obj.status === 'number' ? obj.status : obj.code),
    ),
    body_size: nonNegativeNumber(obj.body_size ?? obj.size ?? obj.length),
    server,
    frameworks,
    cname: s(obj.cname, 512),
    cert: obj.cert ?? obj.certificate ?? null,
    org,
    country,
    province,
    city,
    asn,
    icp,
    risk,
    tags: tags.length ? tags : null,
    source,
    first_seen: first,
    last_seen: last,
    extra,
    raw: rawIn,
  };
  return {
    ...base,
    dedup_key: dedupKey(base),
    legacy_dedup_key: legacyDedupKey(base),
  };
}

function sha1(value: string): string {
  return crypto.createHash('sha1').update(value).digest('hex');
}

function validStatusCode(value: any): number | null {
  const valueNumber = n(value);
  return valueNumber !== null &&
    Number.isInteger(valueNumber) &&
    valueNumber >= 100 &&
    valueNumber <= 599
    ? valueNumber
    : null;
}

function nonNegativeNumber(value: any): number | null {
  const valueNumber = n(value);
  return valueNumber !== null && valueNumber >= 0 ? valueNumber : null;
}

function portFromHost(host: string | null): number | null {
  if (!host) return null;
  const bracketed = /^\[[^\]]+\]:(\d+)$/.exec(host);
  if (bracketed) return n(bracketed[1]);
  if ((host.match(/:/g) || []).length === 1) {
    const matched = /:(\d+)$/.exec(host);
    if (matched) return n(matched[1]);
  }
  return null;
}

/** Stable natural identity across sources. Mutable observation fields are deliberately excluded. */
function dedupKey(a: Omit<NormalizedAsset, 'dedup_key' | 'legacy_dedup_key'>): string {
  let identity: string;
  if (['app','miniapp','wechat'].includes(a.type)) identity = mobileIdentity(a);
  else if (a.url) identity = `url:${a.url}`;
  else if (a.port && (a.ip || a.host))
    identity = `socket:${a.ip || a.host}:${a.port}:${a.protocol || ''}`;
  else if (a.type === 'email' && a.host) identity = `email:${a.host}`;
  else if (a.type === 'company' && a.org) identity = `company:${a.org.toLowerCase()}`;
  else if (a.type === 'cert' && a.cert) identity = `cert:${identityJson(a.cert)}`;
  else if (a.ip) identity = `ip:${a.ip}`;
  else if (a.host) identity = `host:${a.host}`;
  else if (a.domain) identity = `domain:${a.domain}`;
  else identity = `fallback:${a.org || a.icp || identityJson(a.raw)}`;
  return sha1([a.type, identity].join('|'));
}

const IDENTITY_IGNORED_KEYS = new Set([
  'source',
  'title',
  'web_title',
  'status',
  'status_code',
  'code',
  'body_size',
  'size',
  'length',
  'server',
  'webserver',
  'frameworks',
  'fingerprints',
  'tech',
  'risk',
  'severity',
  'tags',
  'tag',
  'first_seen',
  'last_seen',
  'created_at',
  'updated_at',
  'update_time',
  'task_id',
  'vendor_id',
  'scope_id',
]);

function identityJson(value: unknown): string {
  const seen = new WeakSet<object>();
  let nodes = 0;
  const normalize = (current: unknown, depth: number): unknown => {
    nodes += 1;
    if (nodes > 2_000 || depth > 6) return '[truncated]';
    if (current === null || current === undefined || typeof current === 'boolean')
      return current ?? null;
    if (typeof current === 'number') return Number.isFinite(current) ? current : String(current);
    if (typeof current === 'string') return current.slice(0, 8_192);
    if (typeof current !== 'object') return String(current).slice(0, 8_192);
    if (seen.has(current)) return '[circular]';
    seen.add(current);
    if (Array.isArray(current))
      return current.slice(0, 128).map((item) => normalize(item, depth + 1));
    return Object.fromEntries(
      Object.entries(current as Record<string, unknown>)
        .filter(([key]) => !IDENTITY_IGNORED_KEYS.has(key.toLowerCase()))
        .sort(([left], [right]) => left.localeCompare(right))
        .slice(0, 256)
        .map(([key, item]) => [key, normalize(item, depth + 1)]),
    );
  };
  return JSON.stringify(normalize(value, 0));
}

function legacyDedupKey(a: Omit<NormalizedAsset, 'dedup_key' | 'legacy_dedup_key'>): string {
  return sha1(
    [
      a.type,
      a.source,
      a.host || '',
      a.domain || '',
      a.ip || '',
      a.port ?? '',
      a.protocol || '',
      a.url || '',
      a.title || '',
      a.org || '',
      a.icp || '',
    ].join('|'),
  );
}
