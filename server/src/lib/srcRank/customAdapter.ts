import { decodeHtml, normalizeNameKey, parsePeriod, parseScore } from './adapters';
import type { CustomSourceConfig, RankEntry } from './types';

const UA =
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';

export function assertSafePublicUrl(raw: string, label = 'URL'): string {
  let u: URL;
  try {
    u = new URL(raw.trim());
  } catch {
    throw Object.assign(new Error(`${label} 格式无效`), { statusCode: 400 });
  }
  if (u.protocol !== 'https:' && u.protocol !== 'http:') {
    throw Object.assign(new Error(`${label} 仅支持 HTTP/HTTPS 协议`), { statusCode: 400 });
  }
  const host = u.hostname.toLowerCase();
  if (
    host === 'localhost' ||
    host === '::1' ||
    host === '0.0.0.0' ||
    host.startsWith('127.') ||
    host.startsWith('10.') ||
    host.startsWith('192.168.') ||
    host.startsWith('169.254.') ||
    /^172\.(1[6-9]|2\d|3[01])\./.test(host) ||
    /^100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\./.test(host) ||
    host.endsWith('.internal') ||
    host.endsWith('.local')
  ) {
    throw Object.assign(new Error(`${label} 不允许指向本机或内网地址`), { statusCode: 400 });
  }
  return u.toString();
}

export function renderTemplate(template: string, period: string): string {
  let year = '';
  let month = '';
  let month2 = '';
  let lastDay = '';
  if (/^\d{4}-\d{2}$/.test(period)) {
    const p = parsePeriod(period);
    year = String(p.year);
    month = String(p.month);
    month2 = String(p.month).padStart(2, '0');
    lastDay = String(p.lastDay).padStart(2, '0');
  } else {
    const cst = new Date(Date.now() + 8 * 3600_000);
    const y = cst.getUTCFullYear();
    const m = cst.getUTCMonth() + 1;
    year = String(y);
    month = String(m);
    month2 = String(m).padStart(2, '0');
    lastDay = String(new Date(Date.UTC(y, m, 0)).getUTCDate()).padStart(2, '0');
  }
  return template
    .replace(/\{year\}/g, year)
    .replace(/\{month\}/g, month)
    .replace(/\{month2\}/g, month2)
    .replace(/\{lastDay\}/g, lastDay)
    .replace(/\{period\}/g, period);
}

export function getByPath(obj: any, pathExpr?: string): any {
  const clean = (pathExpr || '').trim();
  if (!clean) return obj;
  let cur = obj;
  for (const part of clean.split('.')) {
    if (cur == null) return undefined;
    cur = cur[part];
  }
  return cur;
}

export function parseCustomJsonPayload(
  sourceKey: string,
  text: string,
  cfg: CustomSourceConfig,
): RankEntry[] {
  const parsed = JSON.parse(text);
  const rows = getByPath(parsed, cfg.items_path);
  if (!Array.isArray(rows)) {
    throw new Error(`json_items_not_array:${cfg.items_path || '(root)'}`);
  }
  const maxItems = Math.max(1, Math.min(500, Number(cfg.max_items) || 100));
  const nameField = (cfg.name_field || 'nickname').trim();
  const scoreField = (cfg.score_field || 'score').trim();
  const rankField = (cfg.rank_field || '').trim();
  const idField = (cfg.id_field || '').trim();
  const teamField = (cfg.team_field || '').trim();

  const map = new Map<string, RankEntry>();
  for (let i = 0; i < rows.length && map.size < maxItems; i++) {
    const r = rows[i];
    if (!r || typeof r !== 'object') continue;
    const displayName = String(getByPath(r, nameField) ?? '').trim();
    if (!displayName) continue;
    const rawId = idField ? getByPath(r, idField) : undefined;
    const userKey =
      rawId != null && String(rawId).trim()
        ? `${sourceKey}:${String(rawId).trim()}`
        : `${sourceKey}:${normalizeNameKey(displayName)}`;
    const rank = rankField ? Math.trunc(parseScore(getByPath(r, rankField))) || i + 1 : i + 1;
    const score = parseScore(getByPath(r, scoreField));
    const teamRaw = teamField ? getByPath(r, teamField) : undefined;
    const teamName = teamRaw != null && String(teamRaw).trim() && String(teamRaw).trim() !== '-'
      ? String(teamRaw).trim()
      : undefined;
    const prev = map.get(userKey);
    if (!prev || rank < prev.rank) {
      map.set(userKey, { userKey, displayName, rank, score, teamName });
    }
  }
  return [...map.values()].sort((a, b) => a.rank - b.rank || b.score - a.score);
}

export function parseCustomHtmlTablePayload(
  sourceKey: string,
  html: string,
  cfg: CustomSourceConfig,
): RankEntry[] {
  const rankCol = Math.max(0, Math.trunc(Number(cfg.rank_col ?? 1)));
  const nameCol = Math.max(1, Math.trunc(Number(cfg.name_col ?? 2)));
  const scoreCol = Math.max(1, Math.trunc(Number(cfg.score_col ?? 3)));
  const teamCol = Math.max(0, Math.trunc(Number(cfg.team_col ?? 0)));
  const maxItems = Math.max(1, Math.min(500, Number(cfg.max_items) || 100));

  const map = new Map<string, RankEntry>();
  const trRe = /<tr[^>]*>([\s\S]*?)<\/tr>/gi;
  let m: RegExpExecArray | null;
  let autoRank = 0;
  while ((m = trRe.exec(html)) !== null && map.size < maxItems) {
    const tds = [...m[1].matchAll(/<td[^>]*>([\s\S]*?)<\/td>/gi)].map((x) => decodeHtml(x[1]));
    if (tds.length < Math.max(nameCol, scoreCol)) continue;
    const displayName = (tds[nameCol - 1] || '').trim();
    if (!displayName) continue;
    const rawRank = rankCol > 0 ? Math.trunc(parseScore(tds[rankCol - 1])) : 0;
    if (rankCol > 0 && rawRank <= 0) continue;
    autoRank += 1;
    const rank = rawRank > 0 ? rawRank : autoRank;
    const score = parseScore(tds[scoreCol - 1]);
    const teamVal = teamCol > 0 ? (tds[teamCol - 1] || '').trim() : '';
    const userKey = `${sourceKey}:${normalizeNameKey(displayName)}`;
    const prev = map.get(userKey);
    if (!prev || rank < prev.rank) {
      map.set(userKey, {
        userKey,
        displayName,
        rank,
        score,
        teamName: teamVal && teamVal !== '-' ? teamVal : undefined,
      });
    }
  }
  return [...map.values()].sort((a, b) => a.rank - b.rank || b.score - a.score);
}

export async function fetchCustomSourcePeriod(
  sourceKey: string,
  cfg: CustomSourceConfig,
  period: string,
  signal?: AbortSignal,
): Promise<{ entries: RankEntry[]; resolvedUrl: string; rawPreview: string }> {
  const resolvedUrl = assertSafePublicUrl(renderTemplate(cfg.url_template, period), '排行榜接口 URL');
  const method = cfg.method === 'POST' ? 'POST' : 'GET';
  const headers: Record<string, string> = {
    'User-Agent': UA,
    Accept: cfg.parser === 'json' ? 'application/json, text/plain, */*' : 'text/html, */*',
    ...(cfg.headers || {}),
  };
  let body: string | undefined;
  if (method === 'POST' && cfg.body_template) {
    body = renderTemplate(cfg.body_template, period);
    if (!Object.keys(headers).some((k) => k.toLowerCase() === 'content-type')) {
      headers['Content-Type'] = body.trim().startsWith('{')
        ? 'application/json'
        : 'application/x-www-form-urlencoded';
    }
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 15_000);
  const onAbort = () => controller.abort();
  signal?.addEventListener('abort', onAbort, { once: true });
  let text = '';
  try {
    const res = await fetch(resolvedUrl, { method, headers, body, signal: controller.signal });
    text = await res.text();
    if (!res.ok) throw new Error(`http_${res.status}:${text.slice(0, 120)}`);
  } finally {
    clearTimeout(timer);
    signal?.removeEventListener('abort', onAbort);
  }

  const entries =
    cfg.parser === 'html_table'
      ? parseCustomHtmlTablePayload(sourceKey, text, cfg)
      : parseCustomJsonPayload(sourceKey, text, cfg);

  return {
    entries,
    resolvedUrl,
    rawPreview: text.replace(/\s+/g, ' ').slice(0, 300),
  };
}
