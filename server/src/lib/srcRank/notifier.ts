import crypto from 'node:crypto';
import type { SourceRegion, SrcRankChannelRow, SrcRankEventRow } from './types';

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

function fmtDisplayNum(n: number): string {
  const val = Number.isInteger(n) ? n : Number(n.toFixed(2));
  return val.toLocaleString('en-US');
}

function rankBadge(oldRank: number | null, newRank: number): string {
  if (newRank === 1) return '🥇';
  if (newRank === 2) return '🥈';
  if (newRank === 3) return '🥉';
  if (oldRank == null) return '🆕';
  if (newRank < oldRank) return '📈';
  return '⚡';
}

function formatRankChange(oldRank: number | null, newRank: number): string {
  if (oldRank == null) return `新上榜 → **第 ${newRank} 名**`;
  const diff = oldRank - newRank;
  const arrow = diff > 0 ? `（↑${diff}）` : '';
  return `第 ${oldRank} 名 → **第 ${newRank} 名**${arrow}`;
}

export type NotificationEvent = Pick<
  SrcRankEventRow,
  'display_name' | 'old_rank' | 'new_rank' | 'old_score' | 'new_score' | 'delta_score'
>;

export interface NotificationOptions {
  siteUrl?: string;
  region?: SourceRegion;
}

export function formatEventLine(ev: NotificationEvent): string {
  const rankPart =
    ev.old_rank == null ? `新上榜→${ev.new_rank}` : `名次${ev.old_rank}→${ev.new_rank}`;
  return `- ${ev.display_name} ${rankPart} ${fmtNum(ev.old_score)}→${fmtNum(ev.new_score)} (+${fmtNum(ev.delta_score)})`;
}

export function buildNotificationMarkdown(
  sourceName: string,
  boardPeriod: string,
  events: NotificationEvent[],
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

/** Clean, card-framed DingTalk ActionCard (uses double newlines so DingTalk renders every line crisply). */
export function buildDingTalkPayload(
  sourceName: string,
  boardPeriod: string,
  events: NotificationEvent[],
  detectedAt: string | Date = new Date(),
  opts: NotificationOptions = {},
): Record<string, unknown> {
  const periodLabel = formatBoardPeriodLabel(boardPeriod);
  const regionLabel = opts.region === 'foreign' ? '国外' : '国内';
  const timeStr = formatBeijingTime(detectedAt);
  const maxShow = 15;
  const shown = events.slice(0, maxShow);
  const restCount = Math.max(0, events.length - shown.length);

  const blocks: string[] = [
    `### 🏆 SRC 榜单更新 · ${sourceName}`,
    `> **周期**：${periodLabel} ｜ **区域**：${regionLabel}\n>\n> **时间**：${timeStr} ｜ **变动**：${events.length} 条`,
  ];

  for (const ev of shown) {
    const icon = rankBadge(ev.old_rank, ev.new_rank);
    const hot = ev.delta_score >= 1000 ? '🔥 ' : '';
    blocks.push(
      `---\n\n${icon} **${ev.display_name}**　${hot}**+${fmtDisplayNum(ev.delta_score)}**\n\n名次：${formatRankChange(
        ev.old_rank,
        ev.new_rank,
      )}\n\n积分：${fmtDisplayNum(ev.old_score)} → **${fmtDisplayNum(ev.new_score)}**`,
    );
  }
  if (restCount > 0) {
    blocks.push(`---\n\n> 另有 **${restCount}** 条变动，请前往平台查看完整记录`);
  }

  const text = blocks.join('\n\n');
  const title = `SRC榜单更新 · ${sourceName} ${periodLabel}`;

  if (opts.siteUrl && /^https?:\/\//i.test(opts.siteUrl)) {
    return {
      msgtype: 'actionCard',
      actionCard: {
        title,
        text,
        hideAvatar: '0',
        singleTitle: '查看官方榜单 →',
        singleURL: opts.siteUrl,
      },
    };
  }
  return {
    msgtype: 'markdown',
    markdown: { title, text },
  };
}

export function buildFeishuPayload(
  markdown: string,
  secret = '',
  nowMs = Date.now(),
  meta?: {
    sourceName?: string;
    boardPeriod?: string;
    events?: NotificationEvent[];
    detectedAt?: string | Date;
    opts?: NotificationOptions;
  },
): Record<string, unknown> {
  let headerTitle = 'SRC榜单更新';
  let headerTemplate: 'red' | 'blue' | 'carmine' = 'red';
  let elements: Array<Record<string, unknown>> = [{ tag: 'markdown', content: markdown }];

  if (meta?.sourceName && meta?.events?.length) {
    const periodLabel = formatBoardPeriodLabel(meta.boardPeriod || '');
    const regionLabel = meta.opts?.region === 'foreign' ? '国外' : '国内';
    const maxDelta = Math.max(...meta.events.map((e) => e.delta_score));
    headerTitle = `🏆 SRC 榜单更新 · ${meta.sourceName} ${periodLabel}`;
    headerTemplate = maxDelta >= 1000 ? 'red' : 'blue';

    const shown = meta.events.slice(0, 15);
    const lines = shown.map((ev) => {
      const icon = rankBadge(ev.old_rank, ev.new_rank);
      const hot = ev.delta_score >= 1000 ? '🔥 ' : '';
      return `${icon} **${ev.display_name}**  ${hot}<font color='green'>**+${fmtDisplayNum(
        ev.delta_score,
      )}**</font>\n名次：${formatRankChange(ev.old_rank, ev.new_rank)} ｜ 积分：${fmtDisplayNum(
        ev.old_score,
      )} → **${fmtDisplayNum(ev.new_score)}**`;
    });
    if (meta.events.length > shown.length) {
      lines.push(`<font color='grey'>另有 ${meta.events.length - shown.length} 条变动请前往平台查看</font>`);
    }

    elements = [
      { tag: 'markdown', content: lines.join('\n\n') },
      { tag: 'hr' },
      {
        tag: 'note',
        elements: [
          {
            tag: 'plain_text',
            content: `${regionLabel} SRC ｜ 变动 ${meta.events.length} 条 ｜ ${formatBeijingTime(
              meta.detectedAt || new Date(),
            )}`,
          },
        ],
      },
    ];
    if (meta.opts?.siteUrl && /^https?:\/\//i.test(meta.opts.siteUrl)) {
      elements.push({
        tag: 'action',
        actions: [
          {
            tag: 'button',
            text: { tag: 'plain_text', content: '查看官方榜单' },
            type: 'default',
            url: meta.opts.siteUrl,
          },
        ],
      });
    }
  }

  const payload: Record<string, unknown> = {
    msg_type: 'interactive',
    card: {
      config: { wide_screen_mode: true },
      header: {
        template: headerTemplate,
        title: { tag: 'plain_text', content: headerTitle },
      },
      elements,
    },
  };
  if (secret.trim()) {
    const ts = String(Math.floor(nowMs / 1000));
    payload.timestamp = ts;
    payload.sign = signFeishu(ts, secret.trim());
  }
  return payload;
}

export function buildWeComPayload(
  sourceName: string,
  boardPeriod: string,
  events: NotificationEvent[],
  detectedAt: string | Date = new Date(),
  opts: NotificationOptions = {},
): Record<string, unknown> {
  const periodLabel = formatBoardPeriodLabel(boardPeriod);
  const regionLabel = opts.region === 'foreign' ? '国外' : '国内';
  const shown = events.slice(0, 15);
  const lines = [
    `### 🏆 SRC 榜单更新 · ${sourceName}（${periodLabel}）`,
    `> <font color="comment">${regionLabel} SRC ｜ ${formatBeijingTime(detectedAt)} ｜ 共 ${events.length} 条</font>`,
    ...shown.map((ev) => {
      const icon = rankBadge(ev.old_rank, ev.new_rank);
      return `${icon} **${ev.display_name}** <font color="info">+${fmtDisplayNum(
        ev.delta_score,
      )}</font>\n> 名次：${formatRankChange(ev.old_rank, ev.new_rank)} ｜ 积分：${fmtDisplayNum(
        ev.old_score,
      )} → ${fmtDisplayNum(ev.new_score)}`;
    }),
  ];
  return {
    msgtype: 'markdown',
    markdown: { content: lines.join('\n') },
  };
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
  opts: NotificationOptions = {},
): Promise<void> {
  const markdown = buildNotificationMarkdown(sourceName, boardPeriod, events, detectedAt);
  let url = channel.webhook_url.trim();
  let body: Record<string, unknown>;

  if (channel.channel_type === 'feishu') {
    body = buildFeishuPayload(markdown, channel.secret, Date.now(), {
      sourceName,
      boardPeriod,
      events,
      detectedAt,
      opts,
    });
  } else if (channel.channel_type === 'wecom') {
    body = buildWeComPayload(sourceName, boardPeriod, events, detectedAt, opts);
  } else if (channel.channel_type === 'dingtalk') {
    if (channel.secret.trim()) {
      const ts = Date.now();
      const sign = signDingTalk(ts, channel.secret.trim());
      url += (url.includes('?') ? '&' : '?') + `timestamp=${ts}&sign=${sign}`;
    }
    body = buildDingTalkPayload(sourceName, boardPeriod, events, detectedAt, opts);
  } else if (channel.channel_type === 'telegram') {
    const periodLabel = formatBoardPeriodLabel(boardPeriod);
    const lines = [
      `🏆 SRC 榜单更新 · ${sourceName} ${periodLabel}`,
      `🕒 ${formatBeijingTime(detectedAt)}`,
      '',
      ...events.slice(0, 15).map((ev) => {
        const icon = rankBadge(ev.old_rank, ev.new_rank);
        const rankTxt =
          ev.old_rank == null ? `新上榜→#${ev.new_rank}` : `#${ev.old_rank}→#${ev.new_rank}`;
        return `${icon} ${ev.display_name}  +${fmtDisplayNum(ev.delta_score)}\n   ${rankTxt} | ${fmtDisplayNum(
          ev.old_score,
        )} → ${fmtDisplayNum(ev.new_score)}`;
      }),
    ];
    body = {
      chat_id: channel.secret.trim() || undefined,
      text: lines.join('\n'),
      disable_web_page_preview: true,
    };
  } else {
    body = {
      title: `SRC榜单更新 · ${sourceName} ${formatBoardPeriodLabel(boardPeriod)}`,
      source: sourceName,
      region: opts.region || 'domestic',
      period: boardPeriod,
      site_url: opts.siteUrl || '',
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
