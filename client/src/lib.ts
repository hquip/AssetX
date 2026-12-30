export const RISK_LABEL: Record<string, string> = {
  critical: '严重',
  high: '高危',
  medium: '中危',
  low: '低危',
  info: '信息',
};

// 风险从高到低的权重，只用来排序（数越大越危险）。RISK_LABEL 是对象，键的顺序
// 不能当排序依据，所以单独列一份。
export const RISK_ORDER: Record<string, number> = {
  critical: 5,
  high: 4,
  medium: 3,
  low: 2,
  info: 1,
};

export const TYPE_LABEL: Record<string, string> = {
  web: 'Web',
  domain: '域名',
  subdomain: '子域',
  ip: 'IP',
  port: '端口',
  service: '服务',
  cert: '证书',
  company: '企业',
  email: '邮箱',
  leak: '泄露',
  other: '其他',
  app: 'APP', miniapp: '微信小程序', wechat: '微信公众号',
};

export const TASK_STATUS: Record<string, string> = {
  queued: '排队',
  running: '运行中',
  done: '完成',
  failed: '失败',
};

export function cls(...xs: Array<string | false | null | undefined>) {
  return xs.filter(Boolean).join(' ');
}

export function fmtTime(v?: string | null) {
  if (!v) return '—';
  const d = new Date(v);
  if (Number.isNaN(d.getTime())) return v.replace('T', ' ').replace('Z', '');
  const pad = (n: number) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

export function fmtBytes(value?: number | null) {
  if (value == null || !Number.isFinite(value) || value < 0) return '—';
  if (value < 1024) return `${value} B`;
  const units = ['KB', 'MB', 'GB', 'TB'];
  let size = value / 1024;
  let unit = 0;
  while (size >= 1024 && unit < units.length - 1) {
    size /= 1024;
    unit += 1;
  }
  const digits = size >= 10 ? 0 : 1;
  return `${size.toFixed(digits)} ${units[unit]}`;
}

// 资产行的可访问地址：优先用观测到的真实 URL，没有就按子域猜 https。
// url/host 都来自外部上报，不能直接塞进 href —— 只放行 http/https，
// 挡掉 javascript: / data: 这类点一下就执行的协议。
export function siteUrl(row: { url?: string | null; host?: string | null }): string | null {
  const raw = (row.url || '').trim();
  if (/^https?:\/\/\S/i.test(raw)) return raw;
  const host = (row.host || '').trim();
  // 域名/IP(可带端口，IPv6 带方括号)之外的字符一律不认，省得拼出个协议来。
  if (host && /^[a-zA-Z0-9.\-_:[\]]+$/.test(host)) return `https://${host}`;
  return null;
}

export function parseJsonField<T>(v: unknown): T | null {
  if (v == null) return null;
  if (typeof v === 'object') return v as T;
  if (typeof v === 'string') {
    try { return JSON.parse(v) as T; } catch { return null; }
  }
  return null;
}

export function asList(v: unknown): string[] {
  if (Array.isArray(v)) return v.map(String);
  const p = parseJsonField<string[]>(v);
  return Array.isArray(p) ? p.map(String) : [];
}
