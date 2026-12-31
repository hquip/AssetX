import crypto from 'node:crypto';
import type { SrcRankChannelRow, SrcRankEventRow } from './types';

export function formatBeijingTime(isoOrDate: string | Date = new Date()): string {
  const d = typeof isoOrDate === 'string' ? new Date(isoOrDate) : isoOrDate;
  const cst = new Date(d.getTime() + 8 * 3600_000);
  const pad = (n: number) => String(n).padStart(2, '0');
  return `${cst.getUTCFullYear()}-${pad(cst.getUTCMonth() + 1)}-${pad(cst.getUTCDate())} ${pad(
    cst.getUTCHours(),
  )}:${pad(cst.getUTCMinutes())}:${pad(cst.getUTCSeconds())}`;
}

export function formatBoardPeriodLabel(period: string): string {
  const m = /^(\d{4})-(\d{2})$/.exec(period);
  if (m) return `${m[1]}年${Number(m[2])}月`;
  const q = /^(\d{4})-Q([1-4])$/.exec(period);
  if (q) return `${q[1]}年Q${q[2]}`;
  if (period === 'total') return '总榜';
  return period;
}

function fmtNum(n: number): string {
  return Number.isInteger(n) ? String(n) : Number(n.toFixed(2)).toString();
}

export function formatEventLine(ev: Pick<SrcRankEventRow, 'display_name' | 'old_rank' | 'new_rank' | 'old_score' | 'new_score' | 'delta_score'>): string {
  const rankPart =
    ev.old_rank == null ? `新上榜→${ev.new_rank}` : `名次${ev.old_rank}→${ev.new_rank}`;
  return `- ${ev.display_name} ${rankPart} ${fmtNum(ev.old_score)}→${fmtNum(ev.new_score)} (+${fmtNum(ev.delta_score)})`;
}

export function buildNotificationMarkdown(
  sourceName: string,
  boardPeriod: string,
  events: Array<Pick<SrcRankEventRow, 'display_name' | 'old_rank' | 'new_rank' | 'old_score' | 'new_score' | 'delta_score'>>,
  timestamp: string | Date = new Date(),
): string {
  const lines = [
    formatBeijingTime(timestamp),
    `**${sourceName} ${formatBoardPeriodLabel(boardPeriod)}**`,
    ...events.map(formatEventLine),
  ];
  return lines.join('\n');
}

export function signFeishu(timestampSec: string, secret: string): string {
  return crypto.createHmac('sha256', `${timestampSec}\n${secret}`).update('').digest('base64');
}

export function signDingTalk(timestampMs: number, secret: string): string {
  const sig = crypto
    .createHmac('sha256', secret)
    .update(`${timestampMs}\n${secret}`)
    .digest('base64');
  return encodeURIComponent(sig);
}

export function buildFeishuPayload(markdown: string, secret = '', nowMs = Date.now()): Record<string, unknown> {
  const payload: Record<string, unknown> = {
    msg_type: 'interactive',
    card: {
      config: { wide_screen_mode: true },
      header: {
        template: 'red',
        title: { tag: 'plain_text', content: 'SRC榜单更新' },
      },
      elements: [{ tag: 'markdown', content: markdown }],
    },
  };
  if (secret.trim()) {
    const ts = String(Math.floor(nowMs / 1000));
    payload.timestamp = ts;
    payload.sign = signFeishu(ts, secret.trim());
  }
  return payload;
}

export function matchesChannelFilter(
  channel: SrcRankChannelRow,
  sourceKey: string,
  event: Pick<SrcRankEventRow, 'display_name' | 'delta_score' | 'new_rank' | 'region'>,
): boolean {
  const f = channel.filter || {};
  if (f.region && f.region !== 'all' && event.region && f.region !== event.region) {
    return false;
  }
  if (Array.isArray(f.source_keys) && f.source_keys.length > 0 && !f.source_keys.includes(sourceKey)) {
    return false;
  }
  if (typeof f.min_delta === 'number' && f.min_delta > 0 && event.delta_score < f.min_delta) {
    return false;
  }
  if (typeof f.max_rank === 'number' && f.max_rank > 0 && event.new_rank > f.max_rank) {
    return false;
  }
  if (Array.isArray(f.watch_users) && f.watch_users.length > 0) {
    const lower = event.display_name.toLowerCase();
    if (!f.watch_users.some((u) => u && lower.includes(String(u).toLowerCase()))) return false;
  }
  return true;
}

export async function dispatchChannelNotification(
  channel: SrcRankChannelRow,
  sourceName: string,
  boardPeriod: string,
  events: SrcRankEventRow[],
  detectedAt: string | Date = new Date(),
): Promise<void> {
  const markdown = buildNotificationMarkdown(sourceName, boardPeriod, events, detectedAt);
  let url = channel.webhook_url.trim();
  let body: Record<string, unknown>;

  if (channel.channel_type === 'feishu') {
    body = buildFeishuPayload(markdown, channel.secret);
  } else if (channel.channel_type === 'wecom') {
    body = {
      msgtype: 'markdown',
      markdown: { content: `### SRC榜单更新\n${markdown}` },
    };
  } else if (channel.channel_type === 'dingtalk') {
    if (channel.secret.trim()) {
      const ts = Date.now();
      const sign = signDingTalk(ts, channel.secret.trim());
      url += (url.includes('?') ? '&' : '?') + `timestamp=${ts}&sign=${sign}`;
    }
    body = {
      msgtype: 'markdown',
      markdown: { title: `SRC榜单更新 - ${sourceName}`, text: `### SRC榜单更新\n${markdown}` },
    };
  } else if (channel.channel_type === 'telegram') {
    body = {
      chat_id: channel.secret.trim() || undefined,
      text: `SRC榜单更新\n${markdown.replace(/\*\*/g, '')}`,
      disable_web_page_preview: true,
    };
  } else {
    body = {
      title: 'SRC榜单更新',
      source: sourceName,
      period: boardPeriod,
      markdown,
      events,
    };
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 12_000);
  try {
    const res = await fetch(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
      signal: controller.signal,
    });
    const text = await res.text().catch(() => '');
    if (!res.ok) throw new Error(`notify_http_${res.status}:${text.slice(0, 120)}`);
    if (channel.channel_type === 'feishu' || channel.channel_type === 'dingtalk' || channel.channel_type === 'wecom') {
      try {
        const parsed = JSON.parse(text);
        const code = parsed.code ?? parsed.errcode ?? parsed.StatusCode ?? 0;
        if (Number(code) !== 0) {
          throw new Error(`notify_api_code_${code}:${parsed.msg || parsed.errmsg || ''}`);
        }
      } catch (e) {
        if ((e as Error).message.startsWith('notify_api_code_')) throw e;
      }
    }
  } finally {
    clearTimeout(timer);
  }
}
