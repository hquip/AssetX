import type { FastifyInstance } from 'fastify';
import { z } from 'zod';
import { db } from '../db';
import { requireAdmin, requireAuth } from '../auth';
import { currentMonthlyPeriods, currentQuarterlyPeriods } from '../lib/srcRank/adapters';
import {
  assertSafePublicUrl,
  fetchCustomSourcePeriod,
  renderTemplate,
} from '../lib/srcRank/customAdapter';
import { dispatchChannelNotification } from '../lib/srcRank/notifier';
import {
  checkSrcRankSource,
  getSrcRankSettings,
  initSrcRankWatch,
  listSrcRankChannels,
  listSrcRankSources,
  parseChannelRow,
  saveSrcRankSettings,
  sendDailySrcDigest,
} from '../lib/srcRank/store';
import type { ChannelFilter, CustomSourceConfig, SrcRankChannelRow } from '../lib/srcRank/types';

function maskChannel(ch: SrcRankChannelRow) {
  const { secret, ...rest } = ch;
  return { ...rest, has_secret: Boolean(secret) };
}

const eventsQuerySchema = z.object({
  region: z.enum(['', 'domestic', 'foreign']).optional().default(''),
  source_key: z.string().max(40).optional().default(''),
  period: z.string().max(20).optional().default(''),
  q: z.string().max(120).optional().default(''),
  min_delta: z.coerce.number().min(0).optional().default(0),
  page: z.coerce.number().int().min(1).max(10000).default(1),
  size: z.coerce.number().int().min(1).max(100).default(30),
});

const snapshotsQuerySchema = z.object({
  source_key: z.string().min(1).max(40),
  period: z.string().max(20).optional().default(''),
  q: z.string().max(120).optional().default(''),
  page: z.coerce.number().int().min(1).max(1000).default(1),
  size: z.coerce.number().int().min(1).max(100).default(50),
});

const customConfigSchema = z.object({
  parser: z.enum(['json', 'html_table']),
  url_template: z.string().trim().min(8).max(1000),
  method: z.enum(['GET', 'POST']).optional().default('GET'),
  headers: z.record(z.string().max(120), z.string().max(2000)).optional(),
  body_template: z.string().max(4000).optional(),
  items_path: z.string().max(200).optional(),
  rank_field: z.string().max(120).optional(),
  name_field: z.string().max(120).optional(),
  score_field: z.string().max(120).optional(),
  id_field: z.string().max(120).optional(),
  team_field: z.string().max(120).optional(),
  rank_col: z.coerce.number().int().min(0).max(30).optional(),
  name_col: z.coerce.number().int().min(1).max(30).optional(),
  score_col: z.coerce.number().int().min(1).max(30).optional(),
  team_col: z.coerce.number().int().min(0).max(30).optional(),
  max_items: z.coerce.number().int().min(1).max(500).optional().default(100),
});

const createSourceSchema = z.object({
  source_key: z
    .string()
    .trim()
    .toLowerCase()
    .regex(/^[a-z0-9][a-z0-9_-]{1,35}$/, '标识仅支持小写字母、数字、下划线和连字符（2~36位）'),
  name: z.string().trim().min(1).max(60),
  region: z.enum(['domestic', 'foreign']).optional().default('domestic'),
  board_mode: z.enum(['monthly', 'quarterly', 'total']).default('monthly'),
  site_url: z.string().trim().max(500).optional().default(''),
  vendor_id: z.coerce.number().int().positive().nullable().optional().default(null),
  interval_seconds: z.coerce.number().int().min(60).max(86400).optional().default(120),
  lookback_months: z.coerce.number().int().min(0).max(3).optional().default(1),
  min_delta_notify: z.coerce.number().int().min(1).max(1_000_000).optional().default(1),
  max_rank_notify: z.coerce.number().int().min(0).max(500).optional().default(0),
  enabled: z.boolean().optional().default(true),
  custom_config: customConfigSchema,
});

const channelFilterSchema = z
  .object({
    region: z.enum(['all', 'domestic', 'foreign']).optional(),
    source_keys: z.array(z.string().max(40)).max(50).optional(),
    min_delta: z.coerce.number().min(0).max(1_000_000).optional(),
    max_rank: z.coerce.number().int().min(0).max(500).optional(),
    watch_users: z.array(z.string().max(80)).max(200).optional(),
  })
  .optional()
  .default({});

const createChannelSchema = z.object({
  name: z.string().trim().min(1).max(80),
  channel_type: z.enum(['feishu', 'wecom', 'dingtalk', 'telegram', 'webhook']),
  webhook_url: z.string().trim().min(8).max(1000),
  secret: z.string().max(512).optional().default(''),
  enabled: z.boolean().optional().default(true),
  filter: channelFilterSchema,
});

const updateChannelSchema = z.object({
  name: z.string().trim().min(1).max(80).optional(),
  channel_type: z.enum(['feishu', 'wecom', 'dingtalk', 'telegram', 'webhook']).optional(),
  webhook_url: z.string().trim().min(8).max(1000).optional(),
  secret: z.string().max(512).optional(),
  clear_secret: z.boolean().optional(),
  enabled: z.boolean().optional(),
  filter: channelFilterSchema.optional(),
});

export default async function srcRankWatchRoutes(app: FastifyInstance) {
  await initSrcRankWatch();

  app.get('/api/src-rank/events', { preHandler: requireAuth }, async (req, reply) => {
    reply.header('Cache-Control', 'private, no-store');
    const qp = eventsQuerySchema.parse(req.query || {});
    const isAdmin = (req as any).user?.role === 'admin';
    const conds: string[] = ['1=1'];
    const params: any[] = [];
    if (qp.region) {
      conds.push('s.region=?');
      params.push(qp.region);
    }
    if (qp.source_key) {
      conds.push('e.source_key=?');
      params.push(qp.source_key);
    }
    if (qp.period) {
      conds.push('e.board_period=?');
      params.push(qp.period);
    }
    if (qp.q) {
      conds.push('e.display_name ILIKE ?');
      params.push('%' + qp.q.replace(/[\\%_]/g, '\\$&') + '%');
    }
    if (qp.min_delta > 0) {
      conds.push('e.delta_score>=?');
      params.push(qp.min_delta);
    }
    const where = conds.join(' AND ');
    const rows = (await db
      .prepare(
        `SELECT e.*, s.name AS source_name, s.region, s.vendor_id, s.site_url
         FROM src_rank_events e
         JOIN src_rank_sources s ON s.source_key=e.source_key
         WHERE ${where}
         ORDER BY e.detected_at DESC, e.id DESC
         LIMIT ? OFFSET ?`,
      )
      .all(...params, qp.size + 1, (qp.page - 1) * qp.size)) as any[];
    const has_more = rows.length > qp.size;
    const items = rows.slice(0, qp.size).map((r) => ({
      ...r,
      id: Number(r.id),
      old_rank: r.old_rank == null ? null : Number(r.old_rank),
      new_rank: Number(r.new_rank),
      old_score: Number(r.old_score),
      new_score: Number(r.new_score),
      delta_score: Number(r.delta_score),
    }));

    const [settings, sources, statRow, periodRows] = await Promise.all([
      isAdmin ? getSrcRankSettings() : Promise.resolve(null),
      listSrcRankSources(isAdmin),
      db
        .prepare(
          `SELECT
             (SELECT COUNT(*) FROM src_rank_events) AS total_events,
             (SELECT COUNT(*) FROM src_rank_events WHERE detected_at >= ?) AS today_events,
             (SELECT COUNT(*) FROM src_rank_sources WHERE enabled=1) AS active_sources,
             (SELECT COUNT(*) FROM src_rank_snapshots) AS tracked_entries`,
        )
        .get(new Date(Date.now() - 24 * 3600_000).toISOString()),
      db
        .prepare(
          `SELECT DISTINCT board_period FROM src_rank_snapshots ORDER BY board_period DESC LIMIT 12`,
        )
        .all() as Promise<Array<{ board_period: string }>>,
    ]);

    const periods = [
      ...new Set([
        ...currentMonthlyPeriods(1),
        ...currentQuarterlyPeriods(),
        ...periodRows.map((p) => p.board_period),
      ]),
    ];
    return {
      settings,
      sources,
      stats: {
        total_events: Number(statRow?.total_events || 0),
        today_events: Number(statRow?.today_events || 0),
        active_sources: Number(statRow?.active_sources || 0),
        tracked_entries: Number(statRow?.tracked_entries || 0),
      },
      periods,
      items,
      has_more,
      page: qp.page,
      size: qp.size,
    };
  });

  app.get('/api/src-rank/snapshots', { preHandler: requireAuth }, async (req, reply) => {
    reply.header('Cache-Control', 'private, no-store');
    const qp = snapshotsQuerySchema.parse(req.query || {});
    const src = (await db
      .prepare('SELECT * FROM src_rank_sources WHERE source_key=?')
      .get(qp.source_key)) as any;
    if (!src) return reply.code(404).send({ error: '监控源不存在' });

    const period =
      qp.period ||
      (src.board_mode === 'monthly'
        ? currentMonthlyPeriods(0)[0]
        : src.board_mode === 'quarterly'
          ? currentQuarterlyPeriods()[0]
          : 'total');

    const conds = ['source_key=?', 'board_period=?'];
    const params: any[] = [qp.source_key, period];
    if (qp.q) {
      conds.push('(display_name ILIKE ? OR team_name ILIKE ?)');
      const pat = '%' + qp.q.replace(/[\\%_]/g, '\\$&') + '%';
      params.push(pat, pat);
    }
    const rows = (await db
      .prepare(
        `SELECT source_key,board_period,user_key,display_name,rank,score,team_name,updated_at
         FROM src_rank_snapshots
         WHERE ${conds.join(' AND ')}
         ORDER BY rank ASC, score DESC
         LIMIT ? OFFSET ?`,
      )
      .all(...params, qp.size + 1, (qp.page - 1) * qp.size)) as any[];
    const has_more = rows.length > qp.size;
    const availPeriods = (await db
      .prepare(
        `SELECT DISTINCT board_period FROM src_rank_snapshots WHERE source_key=? ORDER BY board_period DESC`,
      )
      .all(qp.source_key)) as Array<{ board_period: string }>;

    return {
      source_key: qp.source_key,
      period,
      available_periods: availPeriods.map((p) => p.board_period),
      items: rows.slice(0, qp.size).map((r) => ({
        ...r,
        rank: Number(r.rank),
        score: Number(r.score),
      })),
      has_more,
      page: qp.page,
      size: qp.size,
    };
  });

  app.get('/api/src-rank/sources', { preHandler: requireAuth }, async (req, reply) => {
    reply.header('Cache-Control', 'private, no-store');
    const isAdmin = (req as any).user?.role === 'admin';
    const [sources, vendors] = await Promise.all([
      listSrcRankSources(isAdmin),
      db.prepare('SELECT id,name FROM vendors ORDER BY name ASC, id ASC').all(),
    ]);
    return { sources, vendors };
  });

  /** Preview-test a custom SRC config before saving */
  app.post('/api/src-rank/sources/test-custom', { preHandler: requireAdmin }, async (req, reply) => {
    const body = z
      .object({
        source_key: z.string().trim().max(40).optional().default('preview'),
        board_mode: z.enum(['monthly', 'total']).optional().default('monthly'),
        period: z.string().trim().max(20).optional().default(''),
        custom_config: customConfigSchema,
      })
      .parse(req.body || {});
    const period =
      body.period || (body.board_mode === 'monthly' ? currentMonthlyPeriods(0)[0] : 'total');
    try {
      const res = await fetchCustomSourcePeriod(
        body.source_key || 'preview',
        body.custom_config as CustomSourceConfig,
        period,
      );
      return {
        ok: true,
        period,
        resolved_url: res.resolvedUrl,
        total_parsed: res.entries.length,
        preview: res.entries.slice(0, 10),
        raw_preview: res.rawPreview,
      };
    } catch (err) {
      const msg = String((err as Error)?.message || err);
      const code = Number((err as any)?.statusCode) === 400 ? 400 : 502;
      return reply.code(code).send({ error: `测试抓取失败：${msg}` });
    }
  });

  /** Create a custom SRC monitoring source */
  app.post('/api/src-rank/sources', { preHandler: requireAdmin }, async (req, reply) => {
    const body = createSourceSchema.parse(req.body || {});
    const samplePeriod = body.board_mode === 'monthly' ? currentMonthlyPeriods(0)[0] : 'total';
    assertSafePublicUrl(
      renderTemplate(body.custom_config.url_template, samplePeriod),
      '排行榜接口 URL',
    );
    if (body.site_url) assertSafePublicUrl(body.site_url, '官方榜单网址');

    const exists = await db
      .prepare('SELECT source_key FROM src_rank_sources WHERE source_key=?')
      .get(body.source_key);
    if (exists) {
      return reply.code(409).send({ error: `标识「${body.source_key}」已存在，请换一个唯一标识` });
    }

    const lookback = body.board_mode === 'monthly' ? body.lookback_months : 0;
    await db
      .prepare(
        `INSERT INTO src_rank_sources(
           source_key,name,region,vendor_id,board_mode,site_url,is_custom,config_json,
           enabled,interval_seconds,lookback_months,min_delta_notify,max_rank_notify,next_check_at
         ) VALUES(?,?,?,?,?,?,1,?,?,?,?,?,?,0)`,
      )
      .run(
        body.source_key,
        body.name,
        body.region,
        body.vendor_id,
        body.board_mode,
        body.site_url || '',
        JSON.stringify(body.custom_config),
        body.enabled ? 1 : 0,
        body.interval_seconds,
        lookback,
        body.min_delta_notify,
        body.max_rank_notify,
      );

    const sources = await listSrcRankSources(true);
    return { source: sources.find((s) => s.source_key === body.source_key) };
  });

  /** Bulk update multiple or all SRC monitoring sources */
  app.put('/api/src-rank/sources/bulk', { preHandler: requireAdmin }, async (req) => {
    const body = z
      .object({
        source_keys: z.array(z.string().min(1).max(40)).max(200).optional(),
        region: z.enum(['domestic', 'foreign']).optional(),
        enabled: z.boolean().optional(),
        interval_seconds: z.coerce.number().int().min(60).max(86400).optional(),
        lookback_months: z.coerce.number().int().min(0).max(3).optional(),
        min_delta_notify: z.coerce.number().int().min(1).max(1_000_000).optional(),
        max_rank_notify: z.coerce.number().int().min(0).max(500).optional(),
      })
      .parse(req.body || {});

    const keys = body.source_keys && body.source_keys.length > 0 ? [...new Set(body.source_keys)] : null;
    const rows = (keys
      ? await db
          .prepare(
            `SELECT * FROM src_rank_sources WHERE source_key IN (${keys.map(() => '?').join(',')})`,
          )
          .all(...keys)
      : body.region
        ? await db.prepare('SELECT * FROM src_rank_sources WHERE region=?').all(body.region)
        : await db.prepare('SELECT * FROM src_rank_sources').all()) as any[];

    let updated = 0;
    await db.transaction(async () => {
      for (const cur of rows) {
        const enabled = body.enabled !== undefined ? (body.enabled ? 1 : 0) : cur.enabled;
        const interval = body.interval_seconds ?? Number(cur.interval_seconds);
        const lookback =
          cur.board_mode === 'monthly'
            ? (body.lookback_months ?? Number(cur.lookback_months))
            : 0;
        const minDelta = body.min_delta_notify ?? Number(cur.min_delta_notify);
        const maxRank = body.max_rank_notify ?? Number(cur.max_rank_notify || 0);
        await db
          .prepare(
            `UPDATE src_rank_sources
             SET enabled=?,interval_seconds=?,lookback_months=?,min_delta_notify=?,max_rank_notify=?,next_check_at=0
             WHERE source_key=?`,
          )
          .run(enabled, interval, lookback, minDelta, maxRank, cur.source_key);
        updated += 1;
      }
    });
    const sources = await listSrcRankSources(true);
    return { ok: true, updated, sources };
  });

  app.put('/api/src-rank/sources/:sourceKey', { preHandler: requireAdmin }, async (req, reply) => {
    const sourceKey = String((req.params as any).sourceKey || '').trim();
    const cur = (await db
      .prepare('SELECT * FROM src_rank_sources WHERE source_key=?')
      .get(sourceKey)) as any;
    if (!cur) return reply.code(404).send({ error: '监控源不存在' });

    const body = z
      .object({
        name: z.string().trim().min(1).max(60).optional(),
        region: z.enum(['domestic', 'foreign']).optional(),
        board_mode: z.enum(['monthly', 'quarterly', 'total']).optional(),
        site_url: z.string().trim().max(500).optional(),
        enabled: z.boolean().optional(),
        interval_seconds: z.coerce.number().int().min(60).max(86400).optional(),
        lookback_months: z.coerce.number().int().min(0).max(3).optional(),
        min_delta_notify: z.coerce.number().int().min(1).max(1_000_000).optional(),
        max_rank_notify: z.coerce.number().int().min(0).max(500).optional(),
        vendor_id: z.coerce.number().int().positive().nullable().optional(),
        custom_config: customConfigSchema.optional(),
      })
      .parse(req.body || {});

    const isCustom = Boolean(cur.is_custom);
    const nextBoardMode = isCustom ? (body.board_mode ?? cur.board_mode) : cur.board_mode;
    const nextName = isCustom ? (body.name ?? cur.name) : cur.name;
    const nextRegion = isCustom ? (body.region ?? cur.region ?? 'domestic') : (cur.region ?? 'domestic');
    const nextSiteUrl = isCustom ? (body.site_url ?? cur.site_url) : cur.site_url;
    let nextConfigJson = cur.config_json || '{}';

    if (isCustom && body.custom_config) {
      const samplePeriod = nextBoardMode === 'monthly' ? currentMonthlyPeriods(0)[0] : 'total';
      assertSafePublicUrl(
        renderTemplate(body.custom_config.url_template, samplePeriod),
        '排行榜接口 URL',
      );
      nextConfigJson = JSON.stringify(body.custom_config);
    }
    if (isCustom && body.site_url) assertSafePublicUrl(body.site_url, '官方榜单网址');

    const enabled = body.enabled !== undefined ? (body.enabled ? 1 : 0) : cur.enabled;
    const interval = body.interval_seconds ?? Number(cur.interval_seconds);
    const lookback =
      nextBoardMode === 'monthly' ? (body.lookback_months ?? Number(cur.lookback_months)) : 0;
    const minDelta = body.min_delta_notify ?? Number(cur.min_delta_notify);
    const maxRank = body.max_rank_notify ?? Number(cur.max_rank_notify || 0);
    const vendorId = body.vendor_id !== undefined ? body.vendor_id : cur.vendor_id;

    await db
      .prepare(
        `UPDATE src_rank_sources
         SET name=?,region=?,board_mode=?,site_url=?,config_json=?,enabled=?,interval_seconds=?,lookback_months=?,min_delta_notify=?,max_rank_notify=?,vendor_id=?,next_check_at=0,last_error=''
         WHERE source_key=?`,
      )
      .run(
        nextName,
        nextRegion,
        nextBoardMode,
        nextSiteUrl,
        nextConfigJson,
        enabled,
        interval,
        lookback,
        minDelta,
        maxRank,
        vendorId,
        sourceKey,
      );

    const sources = await listSrcRankSources(true);
    return { source: sources.find((s) => s.source_key === sourceKey) };
  });

  app.delete('/api/src-rank/sources/:sourceKey', { preHandler: requireAdmin }, async (req, reply) => {
    const sourceKey = String((req.params as any).sourceKey || '').trim();
    const cur = (await db
      .prepare('SELECT source_key,is_custom FROM src_rank_sources WHERE source_key=?')
      .get(sourceKey)) as any;
    if (!cur) return reply.code(404).send({ error: '监控源不存在' });
    if (!cur.is_custom) {
      return reply.code(400).send({ error: '内置 SRC 监控源不可删除，可通过开关停用' });
    }
    await db.prepare('DELETE FROM src_rank_sources WHERE source_key=?').run(sourceKey);
    return { ok: true };
  });

  app.post('/api/src-rank/sources/:sourceKey/check', { preHandler: requireAdmin }, async (req, reply) => {
    const sourceKey = String((req.params as any).sourceKey || '').trim();
    const cur = await db
      .prepare('SELECT source_key FROM src_rank_sources WHERE source_key=?')
      .get(sourceKey);
    if (!cur) return reply.code(404).send({ error: '监控源不存在' });
    const result = await checkSrcRankSource(sourceKey, { notify: true });
    return { ok: true, result };
  });

  app.put('/api/src-rank/settings', { preHandler: requireAdmin }, async (req) => {
    const body = z
      .object({
        enabled: z.boolean(),
        default_interval_seconds: z.coerce.number().int().min(60).max(86400).default(120),
        daily_digest_enabled: z.boolean().optional(),
        daily_digest_hour: z.coerce.number().int().min(0).max(23).optional(),
      })
      .parse(req.body || {});
    const settings = await saveSrcRankSettings(body);
    return { settings };
  });

  /** Manually send today's SRC daily summary digest to all enabled channels */
  app.post('/api/src-rank/digest/send', { preHandler: requireAdmin }, async (_req, reply) => {
    const result = await sendDailySrcDigest({ force: true });
    if (result.channelsSent === 0 && result.errors.length > 0) {
      return reply.code(502).send({ error: `日报推送失败：${result.errors.join('；')}` });
    }
    return { ok: true, result };
  });

  app.get('/api/src-rank/channels', { preHandler: requireAdmin }, async (_req, reply) => {
    reply.header('Cache-Control', 'private, no-store');
    const channels = await listSrcRankChannels();
    return { items: channels.map(maskChannel) };
  });

  app.post('/api/src-rank/channels', { preHandler: requireAdmin }, async (req) => {
    const body = createChannelSchema.parse(req.body || {});
    const webhookUrl = assertSafePublicUrl(body.webhook_url, 'Webhook URL');
    const now = new Date().toISOString();
    const row = await db
      .prepare(
        `INSERT INTO src_rank_channels(name,channel_type,webhook_url,secret,enabled,filter_json,created_at,updated_at)
         VALUES(?,?,?,?,?,?,?,?) RETURNING *`,
      )
      .get(
        body.name,
        body.channel_type,
        webhookUrl,
        body.secret || '',
        body.enabled ? 1 : 0,
        JSON.stringify(body.filter || {}),
        now,
        now,
      );
    return { channel: maskChannel(parseChannelRow(row)) };
  });

  app.put('/api/src-rank/channels/:id', { preHandler: requireAdmin }, async (req, reply) => {
    const id = z.coerce.number().int().positive().parse((req.params as any).id);
    const cur = (await db.prepare('SELECT * FROM src_rank_channels WHERE id=?').get(id)) as any;
    if (!cur) return reply.code(404).send({ error: '通知渠道不存在' });
    const body = updateChannelSchema.parse(req.body || {});
    const webhookUrl = body.webhook_url
      ? assertSafePublicUrl(body.webhook_url, 'Webhook URL')
      : cur.webhook_url;
    const secret = body.clear_secret
      ? ''
      : body.secret !== undefined && body.secret !== ''
        ? body.secret
        : cur.secret;
    const filterJson =
      body.filter !== undefined ? JSON.stringify(body.filter as ChannelFilter) : cur.filter_json;
    const now = new Date().toISOString();
    const row = await db
      .prepare(
        `UPDATE src_rank_channels
         SET name=?,channel_type=?,webhook_url=?,secret=?,enabled=?,filter_json=?,updated_at=?,last_error=''
         WHERE id=? RETURNING *`,
      )
      .get(
        body.name ?? cur.name,
        body.channel_type ?? cur.channel_type,
        webhookUrl,
        secret,
        body.enabled !== undefined ? (body.enabled ? 1 : 0) : cur.enabled,
        filterJson,
        now,
        id,
      );
    return { channel: maskChannel(parseChannelRow(row)) };
  });

  app.delete('/api/src-rank/channels/:id', { preHandler: requireAdmin }, async (req) => {
    const id = z.coerce.number().int().positive().parse((req.params as any).id);
    await db.prepare('DELETE FROM src_rank_channels WHERE id=?').run(id);
    return { ok: true };
  });

  app.post('/api/src-rank/channels/test-draft', { preHandler: requireAdmin }, async (req, reply) => {
    const body = z
      .object({
        name: z.string().trim().max(80).optional().default('测试渠道'),
        channel_type: z.enum(['feishu', 'wecom', 'dingtalk', 'telegram', 'webhook']),
        webhook_url: z.string().trim().min(8).max(1000),
        secret: z.string().max(512).optional().default(''),
      })
      .parse(req.body || {});
    const webhookUrl = assertSafePublicUrl(body.webhook_url, 'Webhook URL');
    const now = new Date().toISOString();
    const samplePeriod = currentMonthlyPeriods(0)[0];
    try {
      await dispatchChannelNotification(
        {
          id: 0,
          name: body.name || '测试渠道',
          channel_type: body.channel_type,
          webhook_url: webhookUrl,
          secret: body.secret || '',
          enabled: true,
          filter: {},
          last_sent_at: null,
          last_error: '',
          created_at: now,
          updated_at: now,
        },
        '测试通知 · 小米',
        samplePeriod,
        [
          {
            id: 0,
            source_key: 'xiaomi',
            board_period: samplePeriod,
            user_key: 'test',
            display_name: 'Demo_WhiteHat',
            old_rank: 17,
            new_rank: 11,
            old_score: 2402,
            new_score: 3402,
            delta_score: 1000,
            detected_at: now,
            notified_at: null,
          },
        ],
        now,
        { siteUrl: 'https://sec.xiaomi.com/hero', region: 'domestic' },
      );
      return { ok: true };
    } catch (err) {
      const msg = String((err as Error)?.message || err).slice(0, 300);
      return reply.code(502).send({ error: `测试发送失败：${msg}` });
    }
  });

  app.post('/api/src-rank/channels/:id/test', { preHandler: requireAdmin }, async (req, reply) => {
    const id = z.coerce.number().int().positive().parse((req.params as any).id);
    const cur = (await db.prepare('SELECT * FROM src_rank_channels WHERE id=?').get(id)) as any;
    if (!cur) return reply.code(404).send({ error: '通知渠道不存在' });
    const channel = parseChannelRow(cur);
    const now = new Date().toISOString();
    const samplePeriod = currentMonthlyPeriods(0)[0];
    try {
      await dispatchChannelNotification(
        channel,
        '测试通知 · 小米',
        samplePeriod,
        [
          {
            id: 0,
            source_key: 'xiaomi',
            board_period: samplePeriod,
            user_key: 'test',
            display_name: 'Demo_WhiteHat',
            old_rank: 17,
            new_rank: 11,
            old_score: 2402,
            new_score: 3402,
            delta_score: 1000,
            detected_at: now,
            notified_at: null,
          },
        ],
        now,
        { siteUrl: 'https://sec.xiaomi.com/hero', region: 'domestic' },
      );
      await db
        .prepare(`UPDATE src_rank_channels SET last_sent_at=?,last_error='' WHERE id=?`)
        .run(now, id);
      return { ok: true };
    } catch (err) {
      const msg = String((err as Error)?.message || err).slice(0, 300);
      await db.prepare(`UPDATE src_rank_channels SET last_error=? WHERE id=?`).run(msg, id);
      return reply.code(502).send({ error: `测试发送失败：${msg}` });
    }
  });
}
