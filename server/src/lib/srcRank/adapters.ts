import type { RankEntry, SrcRankAdapter } from './types';

const UA =
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';

async function fetchText(
  url: string,
  headers: Record<string, string> = {},
  signal?: AbortSignal,
  timeoutMs = 15_000,
): Promise<string> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  const onAbort = () => controller.abort();
  signal?.addEventListener('abort', onAbort, { once: true });
  try {
    const res = await fetch(url, {
      headers: {
        'User-Agent': UA,
        Accept: 'application/json, text/plain, */*',
        ...headers,
      },
      signal: controller.signal,
    });
    if (!res.ok) throw new Error(`http_${res.status}`);
    return await res.text();
  } finally {
    clearTimeout(timer);
    signal?.removeEventListener('abort', onAbort);
  }
}

async function fetchJson<T = any>(
  url: string,
  headers: Record<string, string> = {},
  signal?: AbortSignal,
): Promise<T> {
  const text = await fetchText(url, headers, signal);
  return JSON.parse(text) as T;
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

/** 9. 同程 LYSRC（实时贡献榜） */
const lyAdapter: SrcRankAdapter = {
  sourceKey: 'ly',
  name: '同程',
  vendorKeywords: ['同程', 'ly', 'lysrc'],
  boardMode: 'total',
  siteUrl: 'https://sec.ly.com/index.php?m=&c=hall&a=index',
  async fetchPeriod(_period, signal) {
    const html = await fetchText('https://sec.ly.com/index.php?m=&c=hall&a=index', {}, signal);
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
          userKey: `ly:${normalizeNameKey(nick)}`,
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

/** 10. 新浪 SinaSRC（实时英雄榜） */
const sinaAdapter: SrcRankAdapter = {
  sourceKey: 'sina',
  name: '新浪',
  vendorKeywords: ['新浪', 'sina', '微博'],
  boardMode: 'total',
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

export const SRC_RANK_ADAPTERS: SrcRankAdapter[] = [
  xiaomiAdapter,
  bytedanceAdapter,
  tencentAdapter,
  jdAdapter,
  baiduAdapter,
  ctripAdapter,
  alibabaAdapter,
  bilibiliAdapter,
  lyAdapter,
  sinaAdapter,
];

export const SRC_RANK_ADAPTER_MAP = new Map<string, SrcRankAdapter>(
  SRC_RANK_ADAPTERS.map((adapter) => [adapter.sourceKey, adapter]),
);
