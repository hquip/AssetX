import type { FastifyInstance } from 'fastify';
import { db } from '../db';
import { requireAuth } from '../auth';
import { cached } from '../lib/queryCache';
import { allowedVendorIds } from '../lib/vendorScope';
import { isMainThread } from 'node:worker_threads';
import { statsProxyRoutes } from '../lib/libraryWorkers';
import { decorateTaskHealth } from '../lib/taskHealth';
import { overviewAggregates, scopedAggregates } from '../lib/overviewSnapshot';

// 总览这一屏的数字全是全库聚合，没有一个能靠索引直接给出。而 node:sqlite 是同步的、
// 全应用共用 db.ts 里那一个连接，所以重算期间整个 API 连健康检查都在排队 ——
// 首页又是每个人进来第一眼看的，等于每个访客都替全站卡一次。
//
// 分两步治：先把两条最贵的查询换掉（见 TREND_SQL / SOURCES_SQL 的注释），生产库
// （56 万资产、热缓存）实测单次 620ms → 240ms；再整体缓存 60s，命中时一条查询都不发。
// 数字最多陈旧 60s —— 资产总数差几十秒没有任何影响，而推送与增删改会主动失效
// （见 lib/queryCache.ts）。
const TTL_MS = 60_000;

// PostgreSQL computes daily aggregates off the API thread and caches them.
// asset_sources 上有 UNIQUE(asset_id, source)，所以按 source 分组时同一个 asset_id 最多出现一次，
// COUNT(DISTINCT asset_id) 与 COUNT(*) 恒等 —— 但前者要为去重多建一棵临时 B 树。
// 实测 189.7ms → 53.8ms（3.5x）；改写前在生产库上校验过重复组数为 0，两种写法结果完全相同。

async function computeOverview() {
  const data = await overviewAggregates();
  const [vendors, scopes, recentTasks, tasks] = await Promise.all([
    db.prepare('SELECT id,name FROM vendors').all(),
    db
      .prepare(
        'SELECT COUNT(*) FILTER (WHERE vendor_id IS NOT NULL) owned,COUNT(*) FILTER (WHERE vendor_id IS NULL) unowned FROM scopes',
      )
      .get(),
    db
      .prepare(
        'SELECT * FROM assetx_task_health ORDER BY updated_at DESC LIMIT 8',
      )
      .all(),
    db.prepare('SELECT COUNT(*) c FROM tasks').get(),
  ]);
  const riskMap = Object.fromEntries(data.risk.map((row) => [row.risk, row.c]));
  const topVendors = vendors
    .map((v) => ({ ...v, assets: data.vendors[String(v.id)]?.total || 0 }))
    .sort((a, b) => b.assets - a.assets || a.id - b.id)
    .slice(0, 8);
  return {
    total: data.total,
    vendors: vendors.length,
    scopes: scopes.owned,
    scopesUnowned: scopes.unowned,
    tasks: tasks.c,
    high: (riskMap.critical || 0) + (riskMap.high || 0),
    riskMap,
    risk: data.risk,
    byType: data.byType,
    sources: data.sources.slice(0, 8),
    topVendors,
    recentTasks: recentTasks.map(decorateTaskHealth),
    trend: data.trend,
  };
}

// Compute off the API thread during startup, before the first visitor requests
// the homepage. The public route still applies the current user's vendor scope.
export async function prewarmOverview(): Promise<void> {
  await cached('stats:overview', TTL_MS, computeOverview);
}

/**
 * 受限账号（试用会员只能看自己挑的几个 SRC）的总览。
 *
 * 不是把 computeOverview 加个 WHERE 就完事 —— 上面那些写法全是按「全库聚合」调优的，
 * 加上 vendor_id IN (...) 后规划器的选择完全不同。两个最大的厂商（阿里 20.6 万 +
 * 字节 13.4 万，共 33.9 万资产）生产实测：
 *
 *   risk    GROUP BY  863ms → 240ms（强制 idx_assets_vendor_host_cover，否则走
 *                                     idx_assets_vendor 再逐行回表取 risk）
 *   byType  GROUP BY 1092ms → 208ms（同理，强制 idx_assets_vendor_type_lastseen）
 *   total / scopes / topVendors        23ms / 0.4ms / 22ms，本来就走索引
 *
 * 去掉的四项及原因：
 *   trend    —— 没有 (vendor_id, first_seen) 索引，怎么写都要回表：按 vendor 索引驱动
 *               6120ms、强制 first_seen 索引驱动 2499ms（全库近 14 天新增 46.9 万行）。
 *               node:sqlite 同步单连接，这一条就能把整站冻住数秒，不能上。
 *               要给试用账号也显示趋势图，得先建 idx_assets_vendor_firstseen。
 *   sources  —— JOIN 驱动 515ms，而结果对受限账号只有一个 ghost，信息量为零。
 *   tasks / recentTasks —— 任务是平台运维视角，task 的 name/targets 里直接带着别家
 *               厂商的域名，按资产反查任务既慢又会漏出范围外的信息，索性不给。
 *   scopesUnowned —— 无主根域名不属于任何 SRC，受限账号本来就看不到。
 *
 * 前端据 `scoped: true` 隐藏对应卡片。
 */
async function computeScopedOverview(ids: number[]) {
  const empty = {
    total: 0,
    vendors: 0,
    scopes: 0,
    scopesUnowned: 0,
    tasks: 0,
    high: 0,
    riskMap: {} as Record<string, number>,
    risk: [] as any[],
    byType: [] as any[],
    sources: [] as any[],
    topVendors: [] as any[],
    recentTasks: [] as any[],
    trend: [] as any[],
    scoped: true,
  };
  if (!ids.length) return empty;
  const data = await overviewAggregates(),
    counts = scopedAggregates(data, ids);
  const ph = ids.map(() => '?').join(',');
  const [scopes, vendors] = await Promise.all([
    db.prepare(`SELECT COUNT(*) c FROM scopes WHERE vendor_id IN (${ph})`).get(...ids),
    db.prepare(`SELECT id,name FROM vendors WHERE id IN (${ph})`).all(...ids),
  ]);
  const topVendors = vendors
    .map((v) => ({ ...v, assets: data.vendors[String(v.id)]?.total || 0 }))
    .sort((a, b) => b.assets - a.assets || a.id - b.id)
    .slice(0, 8);
  return {
    ...empty,
    ...counts,
    vendors: ids.length,
    scopes: scopes.c,
    high: (counts.riskMap.critical || 0) + (counts.riskMap.high || 0),
    topVendors,
  };
}

export default async function statsRoutes(app: FastifyInstance) {
  if (isMainThread) return await statsProxyRoutes(app);
  app.get('/api/stats/overview', { preHandler: requireAuth }, async (req) => {
    const ids = await allowedVendorIds(req);
    if (ids === null) return await cached('stats:overview', TTL_MS, computeOverview);
    // 缓存 key 带上可见厂商，选同样几个 SRC 的人共用一份，不会把 A 的数字喂给 B。
    return await cached(
      `stats:overview:${ids.join(',')}`,
      TTL_MS,
      async () => await computeScopedOverview(ids),
    );
  });
}
