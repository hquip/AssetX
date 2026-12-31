import crypto from 'node:crypto';
import https from 'node:https';
import type { RankEntry, SrcRankAdapter } from './types';

const UA =
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';

function fetchLegacyTls(
  url: string,
  headers: Record<string, string>,
  timeoutMs: number,
): Promise<string> {
  return new Promise((resolve, reject) => {
    const req = https.get(
      url,
      {
        headers,
        timeout: timeoutMs,
        secureOptions: crypto.constants.SSL_OP_LEGACY_SERVER_CONNECT,
      },
      (res) => {
        const status = res.statusCode || 0;
        const chunks: Buffer[] = [];
        res.on('data', (c) => chunks.push(Buffer.isBuffer(c) ? c : Buffer.from(c)));
        res.on('end', () => {
          const text = Buffer.concat(chunks).toString('utf8');
          if (status < 200 || status >= 300) return reject(new Error(`http_${status}`));
          resolve(text);
        });
      },
    );
    req.on('timeout', () => req.destroy(new Error('timeout')));
    req.on('error', reject);
  });
}

function formatFetchError(err: unknown): string {
  const e = err as any;
  const code = e?.cause?.code || e?.code;
  const msg = e instanceof Error ? e.message : String(err);
  if (e?.name === 'AbortError') return 'request_timeout';
  return code ? `${msg} (${code})` : msg;
}

async function fetchTextOnce(
  url: string,
  reqHeaders: Record<string, string>,
  signal?: AbortSignal,
  timeoutMs = 15_000,
): Promise<string> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  const onAbort = () => controller.abort();
  signal?.addEventListener('abort', onAbort, { once: true });
  try {
    const res = await fetch(url, {
      headers: reqHeaders,
      signal: controller.signal,
    });
    if (!res.ok) throw new Error(`http_${res.status}`);
    return await res.text();
  } catch (err) {
    const causeCode = String((err as any)?.cause?.code || '');
    if (url.startsWith('https://') && causeCode === 'ERR_SSL_UNSAFE_LEGACY_RENEGOTIATION_DISABLED') {
      return await fetchLegacyTls(url, reqHeaders, timeoutMs);
    }
    throw err;
  } finally {
    clearTimeout(timer);
    signal?.removeEventListener('abort', onAbort);
  }
}

async function fetchText(
  url: string,
  headers: Record<string, string> = {},
  signal?: AbortSignal,
  timeoutMs = 15_000,
): Promise<string> {
  const reqHeaders = {
    'User-Agent': UA,
    Accept: 'application/json, text/plain, */*',
    ...headers,
  };
  let lastErr: unknown;
  for (let attempt = 0; attempt < 2; attempt++) {
    try {
      return await fetchTextOnce(url, reqHeaders, signal, timeoutMs);
    } catch (err) {
      lastErr = err;
      if (signal?.aborted || attempt >= 1) break;
      await new Promise((r) => setTimeout(r, 1500));
    }
  }
  throw new Error(formatFetchError(lastErr));
}

async function fetchJson<T = any>(
  url: string,
  headers: Record<string, string> = {},
  signal?: AbortSignal,
): Promise<T> {
  const text = await fetchText(url, headers, signal);
  return JSON.parse(text) as T;
}

async function fetchJsonPost<T = any>(
  url: string,
  payload: unknown,
  headers: Record<string, string> = {},
  signal?: AbortSignal,
  timeoutMs = 15_000,
): Promise<T> {
  const reqHeaders = {
    'User-Agent': UA,
    Accept: 'application/json, text/plain, */*',
    'Content-Type': 'application/json',
    ...headers,
  };
  let lastErr: unknown;
  for (let attempt = 0; attempt < 2; attempt++) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    const onAbort = () => controller.abort();
    signal?.addEventListener('abort', onAbort, { once: true });
    try {
      const res = await fetch(url, {
        method: 'POST',
        headers: reqHeaders,
        body: JSON.stringify(payload),
        signal: controller.signal,
      });
      if (!res.ok) throw new Error(`http_${res.status}`);
      return (await res.json()) as T;
    } catch (err) {
      lastErr = err;
      if (signal?.aborted || attempt >= 1) break;
      await new Promise((r) => setTimeout(r, 1500));
    } finally {
      clearTimeout(timer);
      signal?.removeEventListener('abort', onAbort);
    }
  }
  throw new Error(formatFetchError(lastErr));
}

export function parseScore(val: unknown): number {
  if (typeof val === 'number') return Number.isFinite(val) ? val : 0;
  const cleaned = String(val ?? '').replace(/,/g, '').trim();
  const match = /-?\d+(?:\.\d+)?/.exec(cleaned);
  return match ? Number(match[0]) : 0;
}

export function normalizeNameKey(name: string): string {
  return name.trim().toLowerCase().replace(/\s+/g, ' ');
}

export function decodeHtml(str: string): string {
  return str
    .replace(/&amp;/g, '&')
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&#39;/g, "'")
    .replace(/&nbsp;/g, ' ')
    .replace(/<[^>]+>/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
}

export function parsePeriod(period: string): { year: number; month: number; lastDay: number } {
  const m = /^(\d{4})-(\d{2})$/.exec(period);
  if (!m) throw new Error(`invalid_period:${period}`);
  const year = Number(m[1]);
  const month = Number(m[2]);
  const lastDay = new Date(Date.UTC(year, month, 0)).getUTCDate();
  return { year, month, lastDay };
}

export function parseQuarterPeriod(period: string): { year: number; quarter: number } {
  const m = /^(\d{4})-Q([1-4])$/.exec(period);
  if (!m) throw new Error(`invalid_quarter_period:${period}`);
  return { year: Number(m[1]), quarter: Number(m[2]) };
}

export function currentQuarterlyPeriods(now = new Date()): string[] {
  const cst = new Date(now.getTime() + 8 * 3600_000);
  const y = cst.getUTCFullYear();
  const q = Math.floor(cst.getUTCMonth() / 3) + 1;
  return [`${y}-Q${q}`];
}

/** Return Beijing-time YYYY-MM list: [currentMonth, prevMonth, ...]. */
export function currentMonthlyPeriods(lookbackMonths = 1, now = new Date()): string[] {
  const cst = new Date(now.getTime() + 8 * 3600_000);
  let y = cst.getUTCFullYear();
  let m = cst.getUTCMonth() + 1;
  const count = Math.max(0, Math.min(3, Math.trunc(lookbackMonths))) + 1;
  const out: string[] = [];
  for (let i = 0; i < count; i++) {
    out.push(`${y}-${String(m).padStart(2, '0')}`);
    m -= 1;
    if (m <= 0) {
      m = 12;
      y -= 1;
    }
  }
  return out;
}

function dedupeEntries(items: RankEntry[]): RankEntry[] {
  const map = new Map<string, RankEntry>();
  for (const item of items) {
    if (!item.displayName || !item.userKey || item.rank <= 0) continue;
    const prev = map.get(item.userKey);
    if (!prev || item.rank < prev.rank) map.set(item.userKey, item);
  }
  return [...map.values()].sort((a, b) => a.rank - b.rank || b.score - a.score);
}

/** 1. 小米 MiSRC */
const xiaomiAdapter: SrcRankAdapter = {
  sourceKey: 'xiaomi',
  name: '小米',
  vendorKeywords: ['小米', 'xiaomi', 'misrc'],
  boardMode: 'monthly',
  siteUrl: 'https://sec.xiaomi.com/hero',
  async fetchPeriod(period, signal) {
    const { year, month } = parsePeriod(period);
    const items: RankEntry[] = [];
    for (let page = 1; page <= 6; page++) {
      const url = `https://sec.xiaomi.com/api/v1/hero/unit?measure=month&year=${year}&month=${month}&pageNum=${page}&pageSize=50&type=`;
      const res = await fetchJson<any>(url, { Referer: 'https://sec.xiaomi.com/hero' }, signal);
      if (res?.code !== 0) throw new Error(`xiaomi_code_${res?.code}`);
      const rows = Array.isArray(res?.data?.result) ? res.data.result : [];
      for (const r of rows) {
        const nick = String(r.nickname || '').trim();
        if (!nick) continue;
        items.push({
          userKey: r.hash ? `mi:${r.hash}` : normalizeNameKey(nick),
          displayName: nick,
          rank: Number(r.rank) || items.length + 1,
          score: parseScore(r.sumScore),
          teamName: r.teamName ? String(r.teamName) : undefined,
        });
      }
      if (!res?.data?.hasNext || rows.length < 50) break;
    }
    return dedupeEntries(items);
  },
};

/** 2. 字节 ByteSRC */
const bytedanceAdapter: SrcRankAdapter = {
  sourceKey: 'bytedance',
  name: '字节',
  vendorKeywords: ['字节', '抖音', 'bytedance', 'bytesrc'],
  boardMode: 'monthly',
  siteUrl: 'https://src.bytedance.com/honor',
  async fetchPeriod(period, signal) {
    const { year, month } = parsePeriod(period);
    const currentMonth = currentMonthlyPeriods(0)[0];
    const queryRows = async (withDate: boolean) => {
      const qs = withDate
        ? `page=1&page_size=50&rank_cycle=1&year=${year}&month=${month}`
        : `page=1&page_size=50&rank_cycle=1`;
      const url = `https://src.bytedance.com/api/v2/public/honor_rank/person?${qs}`;
      const res = await fetchJson<any>(url, { Referer: 'https://src.bytedance.com/honor' }, signal);
      if (res?.code !== 0) throw new Error(`bytedance_code_${res?.code}`);
      return Array.isArray(res?.data) ? res.data : [];
    };
    let rows = await queryRows(true);
    // Fallback to default active month board when current month query returns empty
    if (rows.length === 0 && period === currentMonth) {
      rows = await queryRows(false);
    }
    const items: RankEntry[] = rows
      .map((r: any, idx: number) => {
        const nick = String(r.nick_name || r.nickname || '').trim();
        if (!nick) return null;
        return {
          userKey: r.uid != null ? `bd:${r.uid}` : normalizeNameKey(nick),
          displayName: nick,
          rank: Number(r.rank) || idx + 1,
          score: parseScore(r.contribute ?? r.score),
          teamName: r.team_name ? String(r.team_name) : undefined,
        } as RankEntry;
      })
      .filter(Boolean) as RankEntry[];
    return dedupeEntries(items);
  },
};

/** 3. 腾讯 TSRC (Top 1~3 HTML podium + 4~50 JSON API) */
const tencentAdapter: SrcRankAdapter = {
  sourceKey: 'tencent',
  name: '腾讯',
  vendorKeywords: ['腾讯', 'tencent', 'tsrc'],
  boardMode: 'monthly',
  siteUrl: 'https://security.tencent.com/index.php/thanks',
  async fetchPeriod(period, signal) {
    const { year, month } = parsePeriod(period);
    const items: RankEntry[] = [];
    const htmlUrl = `https://security.tencent.com/index.php/thanks?ranktype=month&year=${year}&month=${month}`;
    const html = await fetchText(htmlUrl, {}, signal);
    const parts = html.split(/(?=<div[^>]+class="[^"]*v2-top3-card-\d)/i);
    for (const part of parts.slice(1, 5)) {
      const rankMatch = /v2-top3-card-(\d)/i.exec(part);
      const openIdMatch = /openProfileDialog\(\s*['"]([^'"]+)['"]\s*\)/i.exec(part);
      const nameMatch = /<p[^>]+class="[^"]*v2-top3-username[^"]*"[^>]*>([\s\S]*?)<\/p>/i.exec(part);
      const teamMatch = /<span[^>]+class="[^"]*v2-top3-level[^"]*"[^>]*>([\s\S]*?)<\/span>/i.exec(part);
      const monthScoreMatch =
        /<p[^>]+class="[^"]*v2-top3-stat-value[^"]*"[^>]*>([^<]+)<\/p>\s*<p[^>]+class="[^"]*v2-top3-stat-label[^"]*"[^>]*>\s*(?:本月贡献|该月贡献|月度贡献|贡献值)/i.exec(
          part,
        );
      const wideScoreMatch =
        /<div[^>]+class="[^"]*v2-top3-stat-wide[^"]*"[^>]*>\s*<p[^>]+class="[^"]*v2-top3-stat-value[^"]*"[^>]*>([^<]+)<\/p>/i.exec(
          part,
        );
      const rank = rankMatch ? Number(rankMatch[1]) : 0;
      const nick = nameMatch ? decodeHtml(nameMatch[1]) : '';
      const rawScore = monthScoreMatch ? monthScoreMatch[1] : wideScoreMatch ? wideScoreMatch[1] : '0';
      const score = parseScore(decodeHtml(rawScore));
      const teamClean = teamMatch ? decodeHtml(teamMatch[1]).replace(/^团队[:：]\s*/, '').trim() : '';
      if (nick && rank >= 1 && rank <= 3) {
        items.push({
          userKey: openIdMatch?.[1] ? `tx:${openIdMatch[1].trim()}` : normalizeNameKey(nick),
          displayName: nick,
          rank,
          score,
          teamName: teamClean && teamClean !== '-' ? teamClean : undefined,
        });
      }
    }
    for (let page = 1; page <= 3; page++) {
      const apiUrl = `https://security.tencent.com/index.php/thanks/get_rank_list?ranktype=month&vulntype=0&year=${year}&month=${month}&page=${page}`;
      const res = await fetchJson<any>(
        apiUrl,
        { 'X-Requested-With': 'XMLHttpRequest', Referer: htmlUrl },
        signal,
      );
      if (res?.code !== 0) break;
      const rows = Array.isArray(res?.data) ? res.data : [];
      for (const r of rows) {
        const nick = String(r.nickname || '').trim();
        if (!nick) continue;
        items.push({
          userKey: r.openid ? `tx:${r.openid}` : normalizeNameKey(nick),
          displayName: nick,
          rank: Number(r.rank) || items.length + 1,
          score: parseScore(r.rank_value ?? r.score),
          teamName: r.team_name ? String(r.team_name) : undefined,
        });
      }
      if (rows.length < 15) break;
    }
    return dedupeEntries(items);
  },
};

/** 4. 百度 BSRC */
const baiduAdapter: SrcRankAdapter = {
  sourceKey: 'baidu',
  name: '百度',
  vendorKeywords: ['百度', 'baidu', 'bsrc'],
  boardMode: 'monthly',
  siteUrl: 'https://bsrc.baidu.com/v2/#/rank',
  async fetchPeriod(period, signal) {
    const { year, month, lastDay } = parsePeriod(period);
    const mm = String(month).padStart(2, '0');
    const dd = String(lastDay).padStart(2, '0');
    const url = `https://bsrc.baidu.com/v2/api/rank/user?startTime=${year}-${mm}-01&endTime=${year}-${mm}-${dd}&page=1&pageSize=100`;
    const res = await fetchJson<any>(url, { Referer: 'https://bsrc.baidu.com/v2/' }, signal);
    if (res?.retcode !== 0) throw new Error(`baidu_code_${res?.retcode}`);
    const rows = Array.isArray(res?.retdata?.rank) ? res.retdata.rank : [];
    const items: RankEntry[] = rows
      .map((r: any, idx: number) => {
        const nick = String(r.nickname || '').trim();
        if (!nick) return null;
        return {
          userKey: r.userId != null ? `baidu:${r.userId}` : normalizeNameKey(nick),
          displayName: nick,
          rank: Number(r.rank) || idx + 1,
          score: parseScore(r.score),
          teamName: r.team?.name ? String(r.team.name) : undefined,
        } as RankEntry;
      })
      .filter(Boolean) as RankEntry[];
    return dedupeEntries(items);
  },
};

/** 5. 携程 CSRC */
const ctripAdapter: SrcRankAdapter = {
  sourceKey: 'ctrip',
  name: '携程',
  vendorKeywords: ['携程', 'ctrip', 'csrc'],
  boardMode: 'monthly',
  defaultIntervalSeconds: 300,
  siteUrl: 'https://sec.ctrip.com/ranking',
  async fetchPeriod(period, signal) {
    const { year, month } = parsePeriod(period);
    const mm = String(month).padStart(2, '0');
    const html = await fetchText(`https://sec.ctrip.com/ranking/${year}/${mm}/`, {}, signal);
    const items: RankEntry[] = [];
    const trRe = /<tr[^>]*>([\s\S]*?)<\/tr>/gi;
    let m: RegExpExecArray | null;
    while ((m = trRe.exec(html)) !== null) {
      const tds = [...m[1].matchAll(/<td[^>]*>([\s\S]*?)<\/td>/gi)].map((x) => decodeHtml(x[1]));
      if (tds.length < 3) continue;
      const rank = parseScore(tds[0]);
      const nick = tds[1];
      const score = parseScore(tds[2]);
      if (rank > 0 && nick) {
        items.push({
          userKey: `ctrip:${normalizeNameKey(nick)}`,
          displayName: nick,
          rank,
          score,
        });
      }
    }
    return dedupeEntries(items);
  },
};

/** 6. 京东 JSRC（实时积分榜） */
const jdAdapter: SrcRankAdapter = {
  sourceKey: 'jd',
  name: '京东',
  vendorKeywords: ['京东', 'jd', 'jsrc'],
  boardMode: 'total',
  siteUrl: 'https://security.jd.com/#/thanks',
  async fetchPeriod(_period, signal) {
    const res = await fetchJson<any>(
      'https://security.jd.com/thanks/top_list',
      { Referer: 'https://security.jd.com/' },
      signal,
    );
    const rows = Array.isArray(res?.data) ? res.data : [];
    const items: RankEntry[] = rows
      .map((r: any, idx: number) => {
        const nick = String(r.Nickname || r.Username || '').trim();
        if (!nick) return null;
        return {
          userKey: r.Id ? `jd:${r.Id}` : normalizeNameKey(nick),
          displayName: nick,
          rank: idx + 1,
          score: parseScore(r.TotalScore ?? r.Score),
          teamName: r.TeamName ? String(r.TeamName) : undefined,
        } as RankEntry;
      })
      .filter(Boolean) as RankEntry[];
    return dedupeEntries(items);
  },
};

/** 7. 阿里 ASRC（实时贡献总榜） */
const alibabaAdapter: SrcRankAdapter = {
  sourceKey: 'alibaba',
  name: '阿里',
  vendorKeywords: ['阿里', 'alibaba', 'asrc'],
  boardMode: 'total',
  siteUrl: 'https://security.alibaba.com/',
  async fetchPeriod(_period, signal) {
    const res = await fetchJson<any>(
      'https://security.alibaba.com/api/asrc/pub/tops.json?limit=100',
      { Referer: 'https://security.alibaba.com/' },
      signal,
    );
    const rows = Array.isArray(res?.data?.rows) ? res.data.rows : [];
    const items: RankEntry[] = rows
      .map((r: any, idx: number) => {
        const nick = String(r.nickname || '').trim();
        if (!nick) return null;
        return {
          userKey: r.secretUid ? `ali:${r.secretUid}` : normalizeNameKey(nick),
          displayName: nick,
          rank: idx + 1,
          score: parseScore(r.jifen ?? r.coin),
          teamName: r.team ? String(r.team) : undefined,
        } as RankEntry;
      })
      .filter(Boolean) as RankEntry[];
    return dedupeEntries(items);
  },
};

/** 8. B站 BILISRC（实时贡献榜） */
const bilibiliAdapter: SrcRankAdapter = {
  sourceKey: 'bilibili',
  name: 'B站',
  vendorKeywords: ['哔哩', 'bilibili', 'b站', 'bilisrc'],
  boardMode: 'total',
  defaultIntervalSeconds: 300,
  siteUrl: 'https://security.bilibili.com/thanks/',
  async fetchPeriod(_period, signal) {
    const html = await fetchText('https://security.bilibili.com/thanks/', {}, signal);
    const items: RankEntry[] = [];
    const trRe = /<tr[^>]*>([\s\S]*?)<\/tr>/gi;
    let m: RegExpExecArray | null;
    while ((m = trRe.exec(html)) !== null) {
      const tds = [...m[1].matchAll(/<td[^>]*>([\s\S]*?)<\/td>/gi)].map((x) => decodeHtml(x[1]));
      if (tds.length < 4) continue;
      const rank = parseScore(tds[0]);
      const nick = tds[1];
      const score = parseScore(tds[tds.length - 1]);
      if (rank > 0 && nick) {
        items.push({
          userKey: `bili:${normalizeNameKey(nick)}`,
          displayName: nick,
          rank,
          score,
          teamName: tds[2] && tds[2] !== '-' ? tds[2] : undefined,
        });
      }
    }
    return dedupeEntries(items);
  },
};

/** 8b. 美团 MSRC（月榜，免登录全月一次返回） */
const meituanAdapter: SrcRankAdapter = {
  sourceKey: 'meituan',
  name: '美团',
  vendorKeywords: ['美团', 'meituan', 'msrc'],
  boardMode: 'monthly',
  defaultIntervalSeconds: 120,
  siteUrl: 'https://security.meituan.com/#/honorRoll',
  async fetchPeriod(period, signal) {
    const { year, month } = parsePeriod(period);
    const ym = `${year}-${String(month).padStart(2, '0')}`;
    const url = `https://security.meituan.com/api/honor-list?listType=0&type=month&date=${ym}`;
    const res = await fetchJson<any>(
      url,
      { Referer: 'https://security.meituan.com/' },
      signal,
    );
    if (res?.code !== 200) throw new Error(`meituan_code_${res?.code}`);
    const rows = Array.isArray(res?.data?.items) ? res.data.items : [];
    const items: RankEntry[] = rows
      .map((r: any, idx: number) => {
        const nick = String(r.name || '').trim();
        if (!nick) return null;
        const team = String(r.team || '').trim();
        return {
          userKey: `mt:${normalizeNameKey(nick)}`,
          displayName: nick,
          rank: Number(r.rank) || idx + 1,
          score: parseScore(r.score),
          teamName: team && team !== '无' && team !== '-' ? team : undefined,
        } as RankEntry;
      })
      .filter(Boolean) as RankEntry[];
    return dedupeEntries(items);
  },
};

/** 8c. 快手 KwaiSRC（月榜，免登录 + Referer） */
const kuaishouAdapter: SrcRankAdapter = {
  sourceKey: 'kuaishou',
  name: '快手',
  vendorKeywords: ['快手', 'kuaishou', 'kwaisrc'],
  boardMode: 'monthly',
  defaultIntervalSeconds: 120,
  siteUrl: 'https://security.kuaishou.com/honor',
  async fetchPeriod(period, signal) {
    const { year, month } = parsePeriod(period);
    const items: RankEntry[] = [];
    for (let page = 1; page <= 5; page++) {
      const url = `https://security.kuaishou.com/api/user/ranking/whitehat2?type=month&year=${year}&month=${month}&page=${page}`;
      const res = await fetchJson<any>(
        url,
        {
          Referer: 'https://security.kuaishou.com/honor',
          Origin: 'https://security.kuaishou.com',
        },
        signal,
      );
      if (res?.success !== 1) throw new Error(`kuaishou_code_${res?.success}`);
      const rows = Array.isArray(res?.data) ? res.data : [];
      for (const r of rows) {
        const nick = String(r.name || '').trim();
        if (!nick) continue;
        items.push({
          userKey:
            r.whitehat_ks_id != null
              ? `ks:${String(r.whitehat_ks_id)}`
              : `ks:${normalizeNameKey(nick)}`,
          displayName: nick,
          rank: items.length + 1,
          score: parseScore(r.gongxian ?? r.rank),
          teamName: r.team_name ? String(r.team_name).trim() : undefined,
        });
      }
      if (rows.length < 10) break;
    }
    return dedupeEntries(items);
  },
};

/** 8d. 爱奇艺 71SRC（月榜，自动拉取匿名 bootstrap token，无需用户登录） */
const iqiyiAdapter: SrcRankAdapter = {
  sourceKey: 'iqiyi',
  name: '爱奇艺',
  vendorKeywords: ['爱奇艺', 'iqiyi', '71src'],
  boardMode: 'monthly',
  defaultIntervalSeconds: 300,
  siteUrl: 'https://security.iqiyi.com/#honour',
  async fetchPeriod(period, signal) {
    const { year, month, lastDay } = parsePeriod(period);
    const mm = String(month).padStart(2, '0');
    const dd = String(lastDay).padStart(2, '0');

    // Step 1: Anonymous guest token bootstrap
    const bootRes = await fetch('https://security.iqiyi.com/api/auth/bootstrap?_nc=20260730', {
      headers: {
        'User-Agent': UA,
        Referer: 'https://security.iqiyi.com/',
        Accept: 'application/json, text/plain, */*',
      },
      signal,
    });
    if (!bootRes.ok) throw new Error(`iqiyi_boot_http_${bootRes.status}`);
    const rawCookies =
      typeof (bootRes.headers as any).getSetCookie === 'function'
        ? ((bootRes.headers as any).getSetCookie() as string[])
        : [bootRes.headers.get('set-cookie') || ''];
    const cookieHeader = rawCookies
      .map((c) => c.split(';')[0].trim())
      .filter(Boolean)
      .join('; ');
    if (!cookieHeader) throw new Error('iqiyi_boot_no_cookie');

    // Step 2: Query monthly scoreRank with anonymous guest cookie
    const qs = new URLSearchParams({
      bugMainType: '0',
      startTime: `${year}-${mm}-01 00:00:00`,
      endTime: `${year}-${mm}-${dd} 23:59:59`,
      _nc: '20260730',
    });
    const res = await fetchJson<any>(
      `https://security.iqiyi.com/api/bug/scoreRank?${qs.toString()}`,
      {
        Referer: 'https://security.iqiyi.com/',
        Cookie: cookieHeader,
      },
      signal,
    );
    if (res?.code !== 0) throw new Error(`iqiyi_code_${res?.code}`);
    const rows = Array.isArray(res?.data) ? res.data : [];
    const items: RankEntry[] = rows
      .map((r: any, idx: number) => {
        const nick = String(r.nickName || '').trim();
        if (!nick) return null;
        const team = String(r.group || '').trim();
        return {
          userKey: `iqiyi:${normalizeNameKey(nick)}`,
          displayName: nick,
          rank: Number(r.rank) || idx + 1,
          score: parseScore(r.rankScore),
          teamName: team && team !== '-' ? team : undefined,
        } as RankEntry;
      })
      .filter(Boolean) as RankEntry[];
    return dedupeEntries(items);
  },
};

/** 8e. 贝壳 KeSRC（月榜，POST JSON 免登录） */
const keAdapter: SrcRankAdapter = {
  sourceKey: 'ke',
  name: '贝壳',
  vendorKeywords: ['贝壳', 'ke', 'kesrc', '链家'],
  boardMode: 'monthly',
  defaultIntervalSeconds: 300,
  siteUrl: 'https://security.ke.com/rank',
  async fetchPeriod(period, signal) {
    const { year, month } = parsePeriod(period);
    const items: RankEntry[] = [];
    for (let page = 1; page <= 5; page++) {
      const res = await fetchJsonPost<any>(
        'https://security.ke.com/api/rank/list',
        { type: 'score', delta: 'month', year, month, page },
        {
          Referer: 'https://security.ke.com/rank',
          Origin: 'https://security.ke.com',
        },
        signal,
      );
      if (res?.code !== 200) throw new Error(`ke_code_${res?.code}`);
      const rows = Array.isArray(res?.data?.list) ? res.data.list : [];
      for (const r of rows) {
        const nick = String(r.name || '').trim();
        if (!nick) continue;
        items.push({
          userKey: `ke:${normalizeNameKey(nick)}`,
          displayName: nick,
          rank: Number(r.no) || items.length + 1,
          score: parseScore(r.value),
        });
      }
      const total = Number(res?.data?.total || 0);
      if (rows.length === 0 || items.length >= total) break;
    }
    return dedupeEntries(items);
  },
};

/** 8f. 华为安全奖励计划（季度榜 & 总榜，免登录公开接口） */
function makeHuaweiAdapter(opts: {
  sourceKey: string;
  name: string;
  boardMode: 'quarterly' | 'total';
}): SrcRankAdapter {
  return {
    sourceKey: opts.sourceKey,
    name: opts.name,
    vendorKeywords: ['华为', 'huawei'],
    boardMode: opts.boardMode,
    defaultIntervalSeconds: 300,
    siteUrl: 'https://bugbounty.huawei.com/#/ranking',
    async fetchPeriod(period, signal) {
      let url = 'https://bugbounty.huawei.com/rest.root/ranking/list?type=0';
      if (opts.boardMode === 'quarterly') {
        const { year, quarter } = parseQuarterPeriod(period);
        const startMonth0 = (quarter - 1) * 3;
        const startMs = Date.UTC(year, startMonth0, 1, 0, 0, 0) - 8 * 3600_000;
        const endMs = Date.UTC(year, startMonth0 + 3, 1, 0, 0, 0) - 8 * 3600_000;
        url = `https://bugbounty.huawei.com/rest.root/ranking/list?startTime=${startMs}&endTime=${endMs}&type=0`;
      }
      const rows = await fetchJson<any>(
        url,
        { Referer: 'https://bugbounty.huawei.com/' },
        signal,
      );
      if (!Array.isArray(rows)) throw new Error('huawei_invalid_payload');
      const items: RankEntry[] = [];
      for (let i = 0; i < rows.length && items.length < 100; i++) {
        const r = rows[i];
        const nick = String(r.displayName || '').trim();
        if (!nick || nick === '匿名用户' || nick.toLowerCase() === 'anonymous') continue;
        const team = String(r.team || '').trim();
        items.push({
          userKey: `hw:${normalizeNameKey(nick)}`,
          displayName: nick,
          rank: Number(r.ranking) || i + 1,
          score: parseScore(r.donate),
          teamName: team && team !== '-' ? team : undefined,
        });
      }
      return dedupeEntries(items);
    },
  };
}

const huaweiQuarterAdapter = makeHuaweiAdapter({
  sourceKey: 'huawei',
  name: '华为 季度榜',
  boardMode: 'quarterly',
});

const huaweiAllAdapter = makeHuaweiAdapter({
  sourceKey: 'huawei_all',
  name: '华为 总榜',
  boardMode: 'total',
});

/** Shared helper for ThinkPHP SRC hall tables (/index.php?m=&c=hall&a=index) */
function makeThinkPhpHallAdapter(opts: {
  sourceKey: string;
  name: string;
  vendorKeywords: string[];
  baseUrl: string;
  defaultIntervalSeconds?: number;
}): SrcRankAdapter {
  const url = `${opts.baseUrl.replace(/\/+$/, '')}/index.php?m=&c=hall&a=index`;
  return {
    sourceKey: opts.sourceKey,
    name: opts.name,
    vendorKeywords: opts.vendorKeywords,
    boardMode: 'total',
    defaultIntervalSeconds: opts.defaultIntervalSeconds ?? 1800,
    siteUrl: url,
    async fetchPeriod(_period, signal) {
      const html = await fetchText(url, {}, signal);
      const items: RankEntry[] = [];
      const trRe = /<tr[^>]*>([\s\S]*?)<\/tr>/gi;
      let m: RegExpExecArray | null;
      while ((m = trRe.exec(html)) !== null && items.length < 100) {
        const rowHtml = m[1];
        const tds = [...rowHtml.matchAll(/<td[^>]*>([\s\S]*?)<\/td>/gi)].map((x) => decodeHtml(x[1]));
        if (tds.length < 4) continue;
        const rank = parseScore(tds[0]);
        const nick = tds[1];
        const team = tds[2];
        const score = parseScore(tds[3]);
        const pidMatch = /[?&]pid=([a-zA-Z0-9_-]+)/i.exec(rowHtml);
        if (rank > 0 && nick) {
          items.push({
            userKey: pidMatch?.[1]
              ? `${opts.sourceKey}:${pidMatch[1]}`
              : `${opts.sourceKey}:${normalizeNameKey(nick)}`,
            displayName: nick,
            rank,
            score,
            teamName: team && team !== '-' && team !== '暂无' ? team : undefined,
          });
        }
      }
      return dedupeEntries(items);
    },
  };
}

/** 9~15. ThinkPHP 贡献榜家族（同程、酷狗、Soul、优刻得、吉利、华住、有赞） */
const lyAdapter = makeThinkPhpHallAdapter({
  sourceKey: 'ly',
  name: '同程',
  vendorKeywords: ['同程', 'ly', 'lysrc'],
  baseUrl: 'https://sec.ly.com',
  defaultIntervalSeconds: 300,
});
const kugouAdapter = makeThinkPhpHallAdapter({
  sourceKey: 'kugou',
  name: '酷狗',
  vendorKeywords: ['酷狗', 'kugou'],
  baseUrl: 'https://security.kugou.com',
  defaultIntervalSeconds: 1800,
});
const soulAdapter = makeThinkPhpHallAdapter({
  sourceKey: 'soul',
  name: 'Soul',
  vendorKeywords: ['soul'],
  baseUrl: 'https://security.soulapp.cn',
  defaultIntervalSeconds: 1800,
});
const ucloudAdapter = makeThinkPhpHallAdapter({
  sourceKey: 'ucloud',
  name: '优刻得',
  vendorKeywords: ['ucloud', '优刻得'],
  baseUrl: 'https://src.ucloud.cn',
  defaultIntervalSeconds: 1800,
});
const geelyAdapter = makeThinkPhpHallAdapter({
  sourceKey: 'geely',
  name: '吉利',
  vendorKeywords: ['吉利', 'geely'],
  baseUrl: 'https://security.geely.com',
  defaultIntervalSeconds: 1800,
});
const huazhuAdapter = makeThinkPhpHallAdapter({
  sourceKey: 'huazhu',
  name: '华住',
  vendorKeywords: ['华住', 'huazhu'],
  baseUrl: 'https://sec.huazhu.com',
  defaultIntervalSeconds: 300,
});
const youzanAdapter = makeThinkPhpHallAdapter({
  sourceKey: 'youzan',
  name: '有赞',
  vendorKeywords: ['有赞', 'youzan'],
  baseUrl: 'https://src.youzan.com',
  defaultIntervalSeconds: 300,
});

/** 16. 新浪 SinaSRC（实时英雄榜） */
const sinaAdapter: SrcRankAdapter = {
  sourceKey: 'sina',
  name: '新浪',
  vendorKeywords: ['新浪', 'sina', '微博'],
  boardMode: 'total',
  defaultIntervalSeconds: 1800,
  siteUrl: 'https://sec.sina.com.cn/Hero/index',
  async fetchPeriod(_period, signal) {
    const html = await fetchText('https://sec.sina.com.cn/Hero/index', {}, signal);
    const items: RankEntry[] = [];
    const trRe = /<tr[^>]*>([\s\S]*?)<\/tr>/gi;
    let m: RegExpExecArray | null;
    while ((m = trRe.exec(html)) !== null && items.length < 100) {
      const tds = [...m[1].matchAll(/<td[^>]*>([\s\S]*?)<\/td>/gi)].map((x) => decodeHtml(x[1]));
      if (tds.length < 4) continue;
      const rank = parseScore(tds[0]);
      const nick = tds[1];
      const score = parseScore(tds[tds.length - 1]);
      const team = tds.length >= 5 ? tds[3] : '';
      if (rank > 0 && nick) {
        items.push({
          userKey: `sina:${normalizeNameKey(nick)}`,
          displayName: nick,
          rank,
          score,
          teamName: team && team !== '-' ? team : undefined,
        });
      }
    }
    return dedupeEntries(items);
  },
};

/** 17. 东方财富 EMSRC */
const eastmoneyAdapter: SrcRankAdapter = {
  sourceKey: 'eastmoney',
  name: '东方财富',
  vendorKeywords: ['东方财富', 'eastmoney'],
  boardMode: 'total',
  defaultIntervalSeconds: 1800,
  siteUrl: 'https://security.eastmoney.com/rank',
  async fetchPeriod(_period, signal) {
    const html = await fetchText('https://security.eastmoney.com/rank', {}, signal);
    const items: RankEntry[] = [];
    const trRe = /<tr[^>]*>([\s\S]*?)<\/tr>/gi;
    let m: RegExpExecArray | null;
    while ((m = trRe.exec(html)) !== null && items.length < 100) {
      const tds = [...m[1].matchAll(/<td[^>]*>([\s\S]*?)<\/td>/gi)].map((x) => decodeHtml(x[1]));
      if (tds.length < 4) continue;
      const rank = parseScore(tds[0]);
      const nick = tds[1];
      const team = tds[2];
      const score = parseScore(tds[3]);
      if (rank > 0 && nick) {
        items.push({
          userKey: `em:${normalizeNameKey(nick)}`,
          displayName: nick,
          rank,
          score,
          teamName: team && team !== '-' ? team : undefined,
        });
      }
    }
    return dedupeEntries(items);
  },
};

/** 18. 途牛 TNSRC */
const tuniuAdapter: SrcRankAdapter = {
  sourceKey: 'tuniu',
  name: '途牛',
  vendorKeywords: ['途牛', 'tuniu'],
  boardMode: 'total',
  defaultIntervalSeconds: 1800,
  siteUrl: 'https://sec.tuniu.com/',
  async fetchPeriod(_period, signal) {
    const html = await fetchText('https://sec.tuniu.com/', {}, signal);
    const items: RankEntry[] = [];
    const trRe = /<tr[^>]*>([\s\S]*?)<\/tr>/gi;
    let m: RegExpExecArray | null;
    let seq = 0;
    while ((m = trRe.exec(html)) !== null && items.length < 100) {
      const tds = [...m[1].matchAll(/<td[^>]*>([\s\S]*?)<\/td>/gi)].map((x) => decodeHtml(x[1]));
      if (tds.length < 4) continue;
      const nick = tds[1];
      const team = tds[2];
      const score = parseScore(tds[3]);
      if (!nick || score <= 0) continue;
      seq += 1;
      const rank = parseScore(tds[0]) || seq;
      items.push({
        userKey: `tuniu:${normalizeNameKey(nick)}`,
        displayName: nick,
        rank,
        score,
        teamName: team && team !== '-' ? team : undefined,
      });
    }
    return dedupeEntries(items);
  },
};

/** 19. 唯品会 VSRC（首页实时前三榜） */
const vipAdapter: SrcRankAdapter = {
  sourceKey: 'vip',
  name: '唯品会',
  vendorKeywords: ['唯品会', 'vip', 'vsrc'],
  boardMode: 'total',
  defaultIntervalSeconds: 1800,
  siteUrl: 'https://sec.vip.com/',
  async fetchPeriod(_period, signal) {
    const html = await fetchText('https://sec.vip.com/', {}, signal);
    const items: RankEntry[] = [];
    const slots: Array<[string, number]> = [
      ['hero-first', 1],
      ['hero-second', 2],
      ['hero-third', 3],
    ];
    for (const [cls, rank] of slots) {
      const re = new RegExp(
        `class="[^"]*${cls}[^"]*"[^>]*href="/userinfo/([^";/?]+)[\\s\\S]*?<p[^>]*hero_name[^>]*>([\\s\\S]*?)</p>[\\s\\S]*?贡献值:<span>([^<]+)</span>`,
        'i',
      );
      const m = re.exec(html);
      if (!m) continue;
      const uid = m[1].trim();
      const nick = decodeHtml(m[2]);
      const score = parseScore(m[3]);
      if (nick) {
        items.push({
          userKey: uid ? `vip:${uid}` : `vip:${normalizeNameKey(nick)}`,
          displayName: nick,
          rank,
          score,
        });
      }
    }
    return dedupeEntries(items);
  },
};

/** 20~22. HackerOne (GraphQL: 季度声誉榜 / 季度高危榜 / 总声誉榜) */
function makeHackerOneAdapter(opts: {
  sourceKey: string;
  name: string;
  boardMode: 'quarterly' | 'total';
  gqlKey: 'HIGHEST_REPUTATION' | 'HIGH_CRIT_REPUTATION' | 'ALL_TIME_REPUTATION';
  fragmentType:
    | 'HighestReputationLeaderboardEntry'
    | 'HighCritReputationLeaderboardEntry'
    | 'AllTimeReputationLeaderboardEntry';
  siteUrl: string;
}): SrcRankAdapter {
  return {
    sourceKey: opts.sourceKey,
    name: opts.name,
    region: 'foreign',
    vendorKeywords: ['hackerone'],
    boardMode: opts.boardMode,
    defaultIntervalSeconds: 300,
    siteUrl: opts.siteUrl,
    async fetchPeriod(period, signal) {
      const dateArgs =
        opts.boardMode === 'quarterly'
          ? (() => {
              const { year, quarter } = parseQuarterPeriod(period);
              return `, year: ${year}, quarter: ${quarter}`;
            })()
          : '';
      const query = `{ leaderboard_entries(key: ${opts.gqlKey}${dateArgs}, first: 100) { edges { node { ... on ${opts.fragmentType} { rank reputation user { id username name } } } } } }`;
      const res = await fetchJsonPost<any>('https://hackerone.com/graphql', { query }, {}, signal);
      if (Array.isArray(res?.errors) && res.errors.length > 0) {
        throw new Error(`h1_gql:${String(res.errors[0]?.message || 'error').slice(0, 80)}`);
      }
      const edges = Array.isArray(res?.data?.leaderboard_entries?.edges)
        ? res.data.leaderboard_entries.edges
        : [];
      const items: RankEntry[] = [];
      for (let i = 0; i < edges.length; i++) {
        const node = edges[i]?.node;
        const username = String(node?.user?.username || '').trim();
        if (!username) continue;
        const uid = node?.user?.id ? String(node.user.id) : username;
        items.push({
          userKey: `h1:${uid}`,
          displayName: username,
          rank: Number(node.rank) || i + 1,
          score: parseScore(node.reputation),
        });
      }
      return dedupeEntries(items);
    },
  };
}

const hackeroneQuarterAdapter = makeHackerOneAdapter({
  sourceKey: 'hackerone_quarter',
  name: 'HackerOne 季度榜',
  boardMode: 'quarterly',
  gqlKey: 'HIGHEST_REPUTATION',
  fragmentType: 'HighestReputationLeaderboardEntry',
  siteUrl: 'https://hackerone.com/leaderboard/highest-reputation',
});

const hackeroneHighCritAdapter = makeHackerOneAdapter({
  sourceKey: 'hackerone_highcrit',
  name: 'HackerOne 高危榜',
  boardMode: 'quarterly',
  gqlKey: 'HIGH_CRIT_REPUTATION',
  fragmentType: 'HighCritReputationLeaderboardEntry',
  siteUrl: 'https://hackerone.com/leaderboard/high-crit-reputation',
});

const hackeroneAllAdapter = makeHackerOneAdapter({
  sourceKey: 'hackerone_all',
  name: 'HackerOne 总榜',
  boardMode: 'total',
  gqlKey: 'ALL_TIME_REPUTATION',
  fragmentType: 'AllTimeReputationLeaderboardEntry',
  siteUrl: 'https://hackerone.com/leaderboard/all-time',
});

/** 23. YesWeHack (Global Ranking API) */
const yesWeHackAdapter: SrcRankAdapter = {
  sourceKey: 'yeswehack',
  name: 'YesWeHack',
  region: 'foreign',
  vendorKeywords: ['yeswehack'],
  boardMode: 'total',
  defaultIntervalSeconds: 300,
  siteUrl: 'https://yeswehack.com/ranking',
  async fetchPeriod(_period, signal) {
    const res = await fetchJson<any>(
      'https://api.yeswehack.com/ranking?page=1&resultsPerPage=100',
      {},
      signal,
    );
    const rows = Array.isArray(res?.items) ? res.items : [];
    const items: RankEntry[] = rows
      .map((r: any, idx: number) => {
        const nick = String(r.username || r.slug || '').trim();
        if (!nick) return null;
        return {
          userKey: `ywh:${String(r.slug || nick).toLowerCase()}`,
          displayName: nick,
          rank: Number(r.rank) || idx + 1,
          score: parseScore(r.points),
        } as RankEntry;
      })
      .filter(Boolean) as RankEntry[];
    return dedupeEntries(items);
  },
};

/** 24~25. Intigriti (实时总榜 & 高危榜) */
function makeIntigritiAdapter(opts: {
  sourceKey: string;
  name: string;
  highSeverities: boolean;
}): SrcRankAdapter {
  const qs = opts.highSeverities ? 'amount=100&highSeverities=true' : 'amount=100';
  return {
    sourceKey: opts.sourceKey,
    name: opts.name,
    region: 'foreign',
    vendorKeywords: ['intigriti'],
    boardMode: 'total',
    defaultIntervalSeconds: 300,
    siteUrl: 'https://app.intigriti.com/leaderboard',
    async fetchPeriod(_period, signal) {
      const res = await fetchJson<any>(
        `https://app.intigriti.com/api/leaderboard/leaderboard/platform/alltime?${qs}`,
        {},
        signal,
      );
      const rows = Array.isArray(res) ? res : [];
      const items: RankEntry[] = rows
        .map((r: any, idx: number) => {
          const nick = String(r.userName || '').trim();
          if (!nick) return null;
          return {
            userKey: r.userId ? `inti:${String(r.userId)}` : `inti:${normalizeNameKey(nick)}`,
            displayName: nick,
            rank: Number(r.rank) || idx + 1,
            score: parseScore(r.reputation),
          } as RankEntry;
        })
        .filter(Boolean) as RankEntry[];
      return dedupeEntries(items);
    },
  };
}

const intigritiAllAdapter = makeIntigritiAdapter({
  sourceKey: 'intigriti',
  name: 'Intigriti 总榜',
  highSeverities: false,
});

const intigritiHighAdapter = makeIntigritiAdapter({
  sourceKey: 'intigriti_high',
  name: 'Intigriti 高危榜',
  highSeverities: true,
});

export const SRC_RANK_ADAPTERS: SrcRankAdapter[] = [
  xiaomiAdapter,
  bytedanceAdapter,
  tencentAdapter,
  meituanAdapter,
  kuaishouAdapter,
  iqiyiAdapter,
  keAdapter,
  huaweiQuarterAdapter,
  huaweiAllAdapter,
  jdAdapter,
  baiduAdapter,
  ctripAdapter,
  alibabaAdapter,
  bilibiliAdapter,
  lyAdapter,
  kugouAdapter,
  soulAdapter,
  ucloudAdapter,
  geelyAdapter,
  huazhuAdapter,
  youzanAdapter,
  sinaAdapter,
  eastmoneyAdapter,
  tuniuAdapter,
  vipAdapter,
  hackeroneQuarterAdapter,
  hackeroneHighCritAdapter,
  hackeroneAllAdapter,
  yesWeHackAdapter,
  intigritiAllAdapter,
  intigritiHighAdapter,
];

export const SRC_RANK_ADAPTER_MAP = new Map<string, SrcRankAdapter>(
  SRC_RANK_ADAPTERS.map((adapter) => [adapter.sourceKey, adapter]),
);
