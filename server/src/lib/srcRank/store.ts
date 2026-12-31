import { db } from '../../db';
import {
  SRC_RANK_ADAPTER_MAP,
  SRC_RANK_ADAPTERS,
  currentMonthlyPeriods,
  currentQuarterlyPeriods,
} from './adapters';
import { fetchCustomSourcePeriod } from './customAdapter';
import {
  buildDailyDigestStats,
  dispatchChannelNotification,
  dispatchDailyDigest,
  matchesChannelFilter,
} from './notifier';
import { computeRankDiff } from './diff';
import type {
  ChannelFilter,
  CustomSourceConfig,
  RankEntry,
  SrcRankChannelRow,
  SrcRankEventRow,
  SrcRankSettings,
  SrcRankSourceRow,
} from './types';

export { computeRankDiff, type DiffResult } from './diff';

let initialized = false;

export async function initSrcRankWatch(): Promise<void> {
  if (initialized) return;
  await db.exec(`CREATE TABLE IF NOT EXISTS src_rank_settings (
    id INTEGER PRIMARY KEY CHECK (id=1),
    enabled INTEGER NOT NULL DEFAULT 1,
    default_interval_seconds INTEGER NOT NULL DEFAULT 120,
    daily_digest_enabled INTEGER NOT NULL DEFAULT 1,
    daily_digest_hour INTEGER NOT NULL DEFAULT 22,
    daily_digest_last_date TEXT NOT NULL DEFAULT '',
    worker_heartbeat TEXT,
    last_error TEXT NOT NULL DEFAULT '',
    updated_at TEXT NOT NULL
  )`);
  await db.exec(
    `ALTER TABLE src_rank_settings ADD COLUMN IF NOT EXISTS daily_digest_enabled INTEGER NOT NULL DEFAULT 1`,
  );
  await db.exec(
    `ALTER TABLE src_rank_settings ADD COLUMN IF NOT EXISTS daily_digest_hour INTEGER NOT NULL DEFAULT 22`,
  );
  await db.exec(
    `ALTER TABLE src_rank_settings ADD COLUMN IF NOT EXISTS daily_digest_last_date TEXT NOT NULL DEFAULT ''`,
  );
  await db.exec(`CREATE TABLE IF NOT EXISTS src_rank_sources (
    source_key TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    region TEXT NOT NULL DEFAULT 'domestic',
    vendor_id BIGINT REFERENCES vendors(id) ON DELETE SET NULL,
    board_mode TEXT NOT NULL DEFAULT 'monthly',
    site_url TEXT NOT NULL DEFAULT '',
    is_custom INTEGER NOT NULL DEFAULT 0,
    config_json TEXT NOT NULL DEFAULT '{}',
    enabled INTEGER NOT NULL DEFAULT 1,
    interval_seconds INTEGER NOT NULL DEFAULT 120,
    lookback_months INTEGER NOT NULL DEFAULT 1,
    min_delta_notify INTEGER NOT NULL DEFAULT 1,
    max_rank_notify INTEGER NOT NULL DEFAULT 0,
    last_checked_at TEXT,
    last_ok_at TEXT,
    next_check_at BIGINT NOT NULL DEFAULT 0,
    failure_streak INTEGER NOT NULL DEFAULT 0,
    last_error TEXT NOT NULL DEFAULT ''
  )`);
  // Seamless migration for existing installations created before custom sources
  await db.exec(
    `ALTER TABLE src_rank_sources ADD COLUMN IF NOT EXISTS is_custom INTEGER NOT NULL DEFAULT 0`,
  );
  await db.exec(
    `ALTER TABLE src_rank_sources ADD COLUMN IF NOT EXISTS config_json TEXT NOT NULL DEFAULT '{}'`,
  );
  await db.exec(
    `ALTER TABLE src_rank_sources ADD COLUMN IF NOT EXISTS max_rank_notify INTEGER NOT NULL DEFAULT 0`,
  );
  await db.exec(
    `ALTER TABLE src_rank_sources ADD COLUMN IF NOT EXISTS region TEXT NOT NULL DEFAULT 'domestic'`,
  );

  await db.exec(`CREATE TABLE IF NOT EXISTS src_rank_snapshots (
    source_key TEXT NOT NULL REFERENCES src_rank_sources(source_key) ON DELETE CASCADE,
    board_period TEXT NOT NULL,
    user_key TEXT NOT NULL,
    display_name TEXT NOT NULL,
    rank INTEGER NOT NULL,
    score DOUBLE PRECISION NOT NULL,
    team_name TEXT NOT NULL DEFAULT '',
    updated_at TEXT NOT NULL,
    PRIMARY KEY (source_key, board_period, user_key)
  )`);
  await db.exec(
    `CREATE INDEX IF NOT EXISTS idx_src_rank_snapshots_lookup ON src_rank_snapshots(source_key, board_period, rank)`,
  );
  await db.exec(`CREATE TABLE IF NOT EXISTS src_rank_events (
    id BIGSERIAL PRIMARY KEY,
    source_key TEXT NOT NULL REFERENCES src_rank_sources(source_key) ON DELETE CASCADE,
    board_period TEXT NOT NULL,
    user_key TEXT NOT NULL,
    display_name TEXT NOT NULL,
    old_rank INTEGER,
    new_rank INTEGER NOT NULL,
    old_score DOUBLE PRECISION NOT NULL,
    new_score DOUBLE PRECISION NOT NULL,
    delta_score DOUBLE PRECISION NOT NULL,
    detected_at TEXT NOT NULL,
    notified_at TEXT
  )`);
  await db.exec(
    `CREATE INDEX IF NOT EXISTS idx_src_rank_events_recent ON src_rank_events(detected_at DESC, id DESC)`,
  );
  await db.exec(
    `CREATE INDEX IF NOT EXISTS idx_src_rank_events_source ON src_rank_events(source_key, board_period, detected_at DESC)`,
  );
  await db.exec(`CREATE TABLE IF NOT EXISTS src_rank_channels (
    id BIGSERIAL PRIMARY KEY,
    name TEXT NOT NULL,
    channel_type TEXT NOT NULL,
    webhook_url TEXT NOT NULL,
    secret TEXT NOT NULL DEFAULT '',
    enabled INTEGER NOT NULL DEFAULT 1,
    filter_json TEXT NOT NULL DEFAULT '{}',
    last_sent_at TEXT,
    last_error TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
  )`);

  const now = new Date().toISOString();
  await db
    .prepare(
      `INSERT INTO src_rank_settings(id,enabled,default_interval_seconds,updated_at) VALUES(1,1,120,?) ON CONFLICT(id) DO NOTHING`,
    )
    .run(now);

  const vendors = (await db.prepare('SELECT id,name FROM vendors').all()) as Array<{
    id: number;
    name: string;
  }>;
  for (const adapter of SRC_RANK_ADAPTERS) {
    const matched = vendors.find((v) =>
      adapter.vendorKeywords.some((kw) => v.name.toLowerCase().includes(kw.toLowerCase())),
    );
    await db
      .prepare(
        `INSERT INTO src_rank_sources(source_key,name,region,vendor_id,board_mode,site_url,is_custom,config_json,enabled,interval_seconds,lookback_months,min_delta_notify)
         VALUES(?,?,?,?,?,?,0,'{}',1,?,?,1)
         ON CONFLICT(source_key) DO NOTHING`,
      )
      .run(
        adapter.sourceKey,
        adapter.name,
        adapter.region || 'domestic',
        matched ? matched.id : null,
        adapter.boardMode,
        adapter.siteUrl,
        adapter.defaultIntervalSeconds ?? 120,
        adapter.boardMode === 'monthly' ? 1 : 0,
      );
  }
  initialized = true;
}

export async function getSrcRankSettings(): Promise<SrcRankSettings> {
  const row = await db.prepare('SELECT * FROM src_rank_settings WHERE id=1').get();
  return {
    enabled: Boolean(row.enabled),
    default_interval_seconds: Number(row.default_interval_seconds) || 120,
    daily_digest_enabled: row.daily_digest_enabled === undefined ? true : Boolean(row.daily_digest_enabled),
    daily_digest_hour:
      row.daily_digest_hour === undefined || row.daily_digest_hour === null
        ? 22
        : Number(row.daily_digest_hour),
    daily_digest_last_date: String(row.daily_digest_last_date || ''),
    worker_heartbeat: row.worker_heartbeat || null,
    last_error: row.last_error || '',
    updated_at: row.updated_at,
  };
}

export async function saveSrcRankSettings(input: {
  enabled: boolean;
  default_interval_seconds: number;
  daily_digest_enabled?: boolean;
  daily_digest_hour?: number;
}): Promise<SrcRankSettings> {
  const cur = await getSrcRankSettings();
  const digestEnabled =
    input.daily_digest_enabled !== undefined ? input.daily_digest_enabled : cur.daily_digest_enabled;
  const digestHour =
    input.daily_digest_hour !== undefined ? input.daily_digest_hour : cur.daily_digest_hour;
  await db
    .prepare(
      `UPDATE src_rank_settings
       SET enabled=?,default_interval_seconds=?,daily_digest_enabled=?,daily_digest_hour=?,updated_at=?,last_error=''
       WHERE id=1`,
    )
    .run(
      input.enabled ? 1 : 0,
      input.default_interval_seconds,
      digestEnabled ? 1 : 0,
      digestHour,
      new Date().toISOString(),
    );
  return getSrcRankSettings();
}

export function beijingDateParts(now = new Date()): { dateStr: string; hour: number; dayStartUtcIso: string } {
  const cst = new Date(now.getTime() + 8 * 3600_000);
  const y = cst.getUTCFullYear();
  const m = cst.getUTCMonth() + 1;
  const d = cst.getUTCDate();
  const hour = cst.getUTCHours();
  const pad = (n: number) => String(n).padStart(2, '0');
  const dateStr = `${y}-${pad(m)}-${pad(d)}`;
  const startUtcMs = Date.UTC(y, m - 1, d, 0, 0, 0) - 8 * 3600_000;
  return { dateStr, hour, dayStartUtcIso: new Date(startUtcMs).toISOString() };
}

export async function sendDailySrcDigest(options: { force?: boolean } = {}): Promise<{
  skipped: boolean;
  dateStr: string;
  totalEvents: number;
  channelsSent: number;
  errors: string[];
}> {
  const settings = await getSrcRankSettings();
  const { dateStr, hour, dayStartUtcIso } = beijingDateParts();
  if (!options.force) {
    if (!settings.daily_digest_enabled || hour < settings.daily_digest_hour || settings.daily_digest_last_date === dateStr) {
      return { skipped: true, dateStr, totalEvents: 0, channelsSent: 0, errors: [] };
    }
    // Atomically claim today's digest slot so restarts cannot duplicate-send
    const claimed = await db
      .prepare(
        `UPDATE src_rank_settings SET daily_digest_last_date=? WHERE id=1 AND daily_digest_last_date<>?`,
      )
      .run(dateStr, dateStr);
    if (!claimed.changes) {
      return { skipped: true, dateStr, totalEvents: 0, channelsSent: 0, errors: [] };
    }
  }

  const channels = (await listSrcRankChannels()).filter((c) => c.enabled);
  const rawEvents = (await db
    .prepare(
      `SELECT e.*, s.name AS source_name, s.region
       FROM src_rank_events e
       JOIN src_rank_sources s ON s.source_key=e.source_key
       WHERE e.detected_at >= ?
       ORDER BY e.delta_score DESC, e.detected_at DESC`,
    )
    .all(dayStartUtcIso)) as any[];

  const normalizedEvents = rawEvents.map((r) => ({
    ...r,
    id: Number(r.id),
    old_rank: r.old_rank == null ? null : Number(r.old_rank),
    new_rank: Number(r.new_rank),
    old_score: Number(r.old_score),
    new_score: Number(r.new_score),
    delta_score: Number(r.delta_score),
    region: r.region === 'foreign' ? 'foreign' : 'domestic',
  }));

  const nowIso = new Date().toISOString();
  let channelsSent = 0;
  const errors: string[] = [];

  for (const ch of channels) {
    const matched = normalizedEvents.filter((ev) => matchesChannelFilter(ch, ev.source_key, ev));
    const digest = buildDailyDigestStats(dateStr, matched, nowIso);
    try {
      await dispatchDailyDigest(ch, digest);
      channelsSent += 1;
      await db
        .prepare(`UPDATE src_rank_channels SET last_sent_at=?,last_error='' WHERE id=?`)
        .run(nowIso, ch.id);
    } catch (err) {
      const msg = String((err as Error)?.message || err).slice(0, 300);
      errors.push(`${ch.name}:${msg}`);
      await db.prepare(`UPDATE src_rank_channels SET last_error=? WHERE id=?`).run(msg, ch.id);
    }
  }

  if (options.force && channelsSent > 0) {
    await db
      .prepare(`UPDATE src_rank_settings SET daily_digest_last_date=? WHERE id=1`)
      .run(dateStr);
  }
  return {
    skipped: false,
    dateStr,
    totalEvents: normalizedEvents.length,
    channelsSent,
    errors,
  };
}

export async function touchSrcRankHeartbeat(error = ''): Promise<void> {
  await db
    .prepare(`UPDATE src_rank_settings SET worker_heartbeat=?,last_error=? WHERE id=1`)
    .run(new Date().toISOString(), error.slice(0, 500));
}

export function parseSourceRow(r: any): SrcRankSourceRow {
  let customConfig: CustomSourceConfig | null = null;
  if (r.is_custom) {
    try {
      const parsed = r.config_json ? JSON.parse(r.config_json) : null;
      if (parsed && parsed.url_template) customConfig = parsed as CustomSourceConfig;
    } catch {
      customConfig = null;
    }
  }
  return {
    source_key: String(r.source_key),
    name: String(r.name),
    region: r.region === 'foreign' ? 'foreign' : 'domestic',
    vendor_id: r.vendor_id == null ? null : Number(r.vendor_id),
    vendor_name: r.vendor_name ?? null,
    board_mode:
      r.board_mode === 'total' ? 'total' : r.board_mode === 'quarterly' ? 'quarterly' : 'monthly',
    site_url: String(r.site_url || ''),
    is_custom: Boolean(r.is_custom),
    custom_config: customConfig,
    enabled: Boolean(r.enabled),
    interval_seconds: Number(r.interval_seconds),
    lookback_months: Number(r.lookback_months),
    min_delta_notify: Number(r.min_delta_notify),
    max_rank_notify: Number(r.max_rank_notify || 0),
    last_checked_at: r.last_checked_at || null,
    last_ok_at: r.last_ok_at || null,
    next_check_at: Number(r.next_check_at),
    failure_streak: Number(r.failure_streak),
    last_error: String(r.last_error || ''),
    snapshot_count: Number(r.snapshot_count || 0),
  };
}

export async function listSrcRankSources(includeCustomConfig = false): Promise<SrcRankSourceRow[]> {
  const rows = (await db
    .prepare(
      `SELECT s.*, v.name AS vendor_name,
        (SELECT COUNT(*) FROM src_rank_snapshots sn WHERE sn.source_key=s.source_key) AS snapshot_count
       FROM src_rank_sources s
       LEFT JOIN vendors v ON v.id=s.vendor_id
       ORDER BY s.is_custom DESC, s.enabled DESC, s.source_key ASC`,
    )
    .all()) as any[];
  return rows.map((r) => {
    const parsed = parseSourceRow(r);
    if (!includeCustomConfig) {
      // Hide custom headers/secrets from non-admin read responses
      return { ...parsed, custom_config: null };
    }
    return parsed;
  });
}

export async function listSrcRankChannels(): Promise<SrcRankChannelRow[]> {
  const rows = (await db.prepare('SELECT * FROM src_rank_channels ORDER BY id ASC').all()) as any[];
  return rows.map(parseChannelRow);
}

export function parseChannelRow(r: any): SrcRankChannelRow {
  let filter: ChannelFilter = {};
  try {
    filter = r.filter_json ? JSON.parse(r.filter_json) : {};
  } catch {
    filter = {};
  }
  return {
    id: Number(r.id),
    name: String(r.name),
    channel_type: r.channel_type,
    webhook_url: String(r.webhook_url),
    secret: String(r.secret || ''),
    enabled: Boolean(r.enabled),
    filter,
    last_sent_at: r.last_sent_at || null,
    last_error: String(r.last_error || ''),
    created_at: r.created_at,
    updated_at: r.updated_at,
  };
}

export interface CheckSourceSummary {
  source_key: string;
  periods: Array<{
    period: string;
    fetched: number;
    baseline: boolean;
    events: number;
    error?: string;
  }>;
  notified: number;
}

export async function checkSrcRankSource(
  sourceKey: string,
  options: { notify?: boolean; signal?: AbortSignal } = {},
): Promise<CheckSourceSummary> {
  const rawRow = (await db
    .prepare('SELECT * FROM src_rank_sources WHERE source_key=?')
    .get(sourceKey)) as any;
  if (!rawRow) throw new Error(`source_not_found:${sourceKey}`);
  const sourceRow = parseSourceRow(rawRow);
  const builtinAdapter = SRC_RANK_ADAPTER_MAP.get(sourceKey);
  if (!builtinAdapter && !sourceRow.custom_config) {
    throw new Error(`missing_adapter_or_custom_config:${sourceKey}`);
  }

  const periods =
    sourceRow.board_mode === 'monthly'
      ? currentMonthlyPeriods(Number(sourceRow.lookback_months) || 1)
      : sourceRow.board_mode === 'quarterly'
        ? currentQuarterlyPeriods()
        : ['total'];

  const notify = options.notify !== false;
  const channels = notify ? (await listSrcRankChannels()).filter((c) => c.enabled) : [];

  const summary: CheckSourceSummary = { source_key: sourceKey, periods: [], notified: 0 };
  let anySuccess = false;
  const errors: string[] = [];

  for (const period of periods) {
    try {
      let entries: RankEntry[];
      if (sourceRow.is_custom && sourceRow.custom_config) {
        const res = await fetchCustomSourcePeriod(
          sourceKey,
          sourceRow.custom_config,
          period,
          options.signal,
        );
        entries = res.entries;
      } else {
        entries = await builtinAdapter!.fetchPeriod(period, options.signal);
      }

      if (entries.length === 0) {
        summary.periods.push({ period, fetched: 0, baseline: false, events: 0 });
        anySuccess = true;
        continue;
      }

      const prevRows = (await db
        .prepare(
          'SELECT user_key,display_name,rank,score FROM src_rank_snapshots WHERE source_key=? AND board_period=?',
        )
        .all(sourceKey, period)) as Array<{
        user_key: string;
        display_name: string;
        rank: number;
        score: number;
      }>;

      const diff = computeRankDiff(
        prevRows,
        entries,
        Number(sourceRow.min_delta_notify) || 1,
        Number(sourceRow.max_rank_notify) || 0,
      );
      const nowIso = new Date().toISOString();
      const insertedEvents: SrcRankEventRow[] = [];

      await db.transaction(async () => {
        for (const item of entries) {
          await db
            .prepare(
              `INSERT INTO src_rank_snapshots(source_key,board_period,user_key,display_name,rank,score,team_name,updated_at)
               VALUES(?,?,?,?,?,?,?,?)
               ON CONFLICT(source_key,board_period,user_key) DO UPDATE SET
                 display_name=excluded.display_name,
                 rank=excluded.rank,
                 score=excluded.score,
                 team_name=excluded.team_name,
                 updated_at=excluded.updated_at`,
            )
            .run(
              sourceKey,
              period,
              item.userKey,
              item.displayName,
              item.rank,
              item.score,
              item.teamName || '',
              nowIso,
            );
        }
        for (const ev of diff.events) {
          const inserted = await db
            .prepare(
              `INSERT INTO src_rank_events(source_key,board_period,user_key,display_name,old_rank,new_rank,old_score,new_score,delta_score,detected_at)
               VALUES(?,?,?,?,?,?,?,?,?,?) RETURNING id`,
            )
            .get(
              sourceKey,
              period,
              ev.userKey,
              ev.displayName,
              ev.oldRank,
              ev.newRank,
              ev.oldScore,
              ev.newScore,
              ev.deltaScore,
              nowIso,
            );
          insertedEvents.push({
            id: Number(inserted?.id || 0),
            source_key: sourceKey,
            source_name: sourceRow.name,
            region: sourceRow.region,
            board_period: period,
            user_key: ev.userKey,
            display_name: ev.displayName,
            old_rank: ev.oldRank,
            new_rank: ev.newRank,
            old_score: ev.oldScore,
            new_score: ev.newScore,
            delta_score: ev.deltaScore,
            detected_at: nowIso,
            notified_at: null,
          });
        }
      });

      if (insertedEvents.length > 0 && channels.length > 0) {
        const sentIds = new Set<number>();
        for (const ch of channels) {
          const matched = insertedEvents.filter((ev) => matchesChannelFilter(ch, sourceKey, ev));
          if (matched.length === 0) continue;
          try {
            await dispatchChannelNotification(ch, sourceRow.name, period, matched, nowIso, {
              siteUrl: sourceRow.site_url,
              region: sourceRow.region,
            });
            summary.notified += 1;
            for (const ev of matched) sentIds.add(ev.id);
            await db
              .prepare(`UPDATE src_rank_channels SET last_sent_at=?,last_error='' WHERE id=?`)
              .run(nowIso, ch.id);
          } catch (err) {
            await db
              .prepare(`UPDATE src_rank_channels SET last_error=? WHERE id=?`)
              .run(String((err as Error)?.message || err).slice(0, 300), ch.id);
          }
        }
        if (sentIds.size > 0) {
          const ids = [...sentIds].filter((id) => id > 0);
          if (ids.length) {
            const ph = ids.map(() => '?').join(',');
            await db
              .prepare(`UPDATE src_rank_events SET notified_at=? WHERE id IN (${ph})`)
              .run(nowIso, ...ids);
          }
        }
      }

      summary.periods.push({
        period,
        fetched: entries.length,
        baseline: diff.baselineInitialized,
        events: insertedEvents.length,
      });
      anySuccess = true;
    } catch (err) {
      const msg = String((err as Error)?.message || err).slice(0, 200);
      errors.push(`${period}:${msg}`);
      summary.periods.push({ period, fetched: 0, baseline: false, events: 0, error: msg });
    }
  }

  const nowMs = Date.now();
  const nowIso = new Date(nowMs).toISOString();
  const baseIntervalMs = Math.max(60, Number(sourceRow.interval_seconds) || 120) * 1000;
  if (anySuccess && errors.length === 0) {
    const jitter = Math.floor(Math.random() * 15_000);
    await db
      .prepare(
        `UPDATE src_rank_sources SET last_checked_at=?,last_ok_at=?,next_check_at=?,failure_streak=0,last_error='' WHERE source_key=?`,
      )
      .run(nowIso, nowIso, nowMs + baseIntervalMs + jitter, sourceKey);
  } else {
    const nextStreak = Number(sourceRow.failure_streak || 0) + 1;
    const backoffMs = Math.min(30 * 60_000, baseIntervalMs * Math.min(8, 2 ** Math.min(nextStreak, 3)));
    await db
      .prepare(
        `UPDATE src_rank_sources SET last_checked_at=?,last_ok_at=CASE WHEN ? THEN ? ELSE last_ok_at END,next_check_at=?,failure_streak=?,last_error=? WHERE source_key=?`,
      )
      .run(
        nowIso,
        anySuccess ? 1 : 0,
        nowIso,
        nowMs + backoffMs,
        nextStreak,
        errors.join('; ').slice(0, 500),
        sourceKey,
      );
  }
  return summary;
}
