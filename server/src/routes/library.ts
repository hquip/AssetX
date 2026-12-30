import { createHash } from 'node:crypto';
import { primaryAssetOrderSql } from '../lib/assetRepresentative';
import { storedLibraryCounts } from '../lib/hostLibraryCounts';
import { externalFallbackSql } from '../lib/libraryFallback';
import { storedRuleMatchCounts, ruleCountSnapshotInfo } from '../lib/ruleCountSnapshot';
import { JS_HOST_WHITESPACE as JS_TRIM_WHITESPACE } from '../lib/hostWhitespace';
import { isMainThread } from 'node:worker_threads';
import { libraryProxyRoutes } from '../lib/libraryWorkers';
import type { FastifyInstance, FastifyRequest, FastifyReply } from 'fastify';
import { z } from 'zod';
import { requireAuth } from '../auth';
import { db } from '../db';
import { assetFilters } from '../lib/assetsQuery';
import { ensureHostSummaryFresh, dirtyCount } from '../lib/hostSummary';
import { correctedSummaryPage,summaryOrderSql } from '../lib/summaryPage';
import { decorateRuleMatch, RULE_MATCH_SELECT } from './ruleMatches';
import { cached } from '../lib/queryCache';
import { allowedVendorIds, vendorScopeSql } from '../lib/vendorScope';
import { config } from '../config';

const RISK_SCORE_SQL =
  "CASE a.risk WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END";
const RISK_WEIGHT: Record<string, number> = { info: 0, low: 1, medium: 2, high: 3, critical: 4 };

// 分页的 total 与翻页无关：同一组过滤条件翻到第几页，总数都是那一个。但它每页都要重算一次，
// 而带搜索词时 5 路 LIKE 用不上索引（前导 % 决定的），只能扫完 56 万行 assets ——
// 热缓存实测 217ms、冷缓存 1535ms，翻到第 5 页就白白重复付 5 次。
// node:sqlite 的同步计算现已移到只读线程。按过滤条件缓存，数据库提交后自动失效，
// 翻页、来回改排序、同一个搜索词再搜一次都能复用未变化的数据。
// These routes run exclusively on read-only SQLite workers. Every committed
// change on other connections invalidates their cache via PRAGMA data_version.
// With no changes the query result is stable, so timer-based revalidation only
// repeats expensive scans and queues the next request behind them.
const TOTAL_TTL_MS = Infinity;

// step1(本页是哪几个 host)与四个统计列的缓存策略。两者都只取决于「过滤条件 + 分页」，
// 与调用者无关，因此同一个筛选被反复点、来回翻页、多人同时看，都只算第一次。
// 只读线程在下一次请求前通过 SQLite 的提交版本检测写入，随后全量清掉缓存。
const PAGE_TTL_MS = Infinity;
const STATS_TTL_MS = Infinity;

export const LibraryQuery = z.object({
  q: z.string().max(2048).optional(),
  page: z.coerce.number().int().min(1).max(1_000_000).default(1),
  size: z.coerce.number().int().min(1).max(200).default(50),
  vendor_id: z.coerce.number().int().positive().optional(),
  scope_id: z.coerce.number().int().positive().optional(),
  type: z
    .enum([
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
    ])
    .optional(),
  risk: z.enum(['critical', 'high', 'medium', 'low', 'info']).optional(),
  source: z.string().trim().max(64).optional(),
  sort: z.enum(['risk', 'last_seen', 'host', 'path_count']).default('risk'),
  dir: z.enum(['asc', 'desc']).default('desc'),
  // defer:路径数/外链数/关键 JS/规则命中这四列返回 null，交给 /api/asset-library/stats 补。
  // 首屏只需要 step1 分页 + 代表资产(都是索引能直接给出的)，几十毫秒就能出表格；
  // 四个统计要扫明细表，命中最多的那一页实测仍要几秒，不该把整页卡在它们上面。
  // 默认 full 保持老行为，导出、AI API 等一次性取数的调用方不受影响。
  stats: z.enum(['full', 'defer']).default('full'),
});

export const LibraryStatsBody = z.object({
  hosts: z.array(z.string().trim().min(1).max(512)).min(1).max(200),
  q: z.string().max(2048).optional(),
  vendor_id: z.coerce.number().int().positive().optional(),
  scope_id: z.coerce.number().int().positive().optional(),
  type: z
    .enum([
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
    ])
    .optional(),
  risk: z.enum(['critical', 'high', 'medium', 'low', 'info']).optional(),
  source: z.string().trim().max(64).optional(),
});

// step1(仅本页分页)排序键:非 path_count 时直接对聚合结果排序，无需 JOIN 任何明细表。
const STEP1_SORT: Record<string, string> = {
  risk: 'risk_score',
  last_seen: 'last_seen',
  host: 'host',
};

// host_summary 里对应的排序列。四个键在表上都有对应索引，ORDER BY ... LIMIT 直接走索引。
// path_count 那一列存的就是「结构化优先、否则回落 legacy」的成品值，与下面实时聚合分支里
// COALESCE(ps.path_count, g.legacy_path_count) 口径一致，不用在这里再拼表达式（拼了也用不上索引）。
const SUMMARY_SORT: Record<string, string> = {
  risk: 'risk_score',
  last_seen: 'last_seen',
  host: 'host',
  path_count: 'path_count',
};

// host_summary 按 host 预聚合了「该 host 的全部资产」。一旦带上 type/risk/q 等过滤条件，
// 需要的是「只聚合命中行」的结果 —— 例如 risk=high 要的是该 host 下 high 资产的聚合，
// 而汇总表存的是全部资产的 MAX(risk)，两者不等价。所以有任何过滤就必须回退实时聚合。
// vendor_id/scope_id 同样不能直接用：assets.ts 允许单独改某一条资产的 vendor_id，
// 同一 host 下的资产未必同属一个 vendor。
//
// unrestricted=false（受限于 SRC 配额的账号）同样必须回退：host_summary 整张表没有
// vendor 维度，走这条快路径等于把全部厂商的 host 端给对方看。
function canUseHostSummary(
  qp: {
    q?: string;
    vendor_id?: number;
    scope_id?: number;
    type?: string;
    risk?: string;
    source?: string;
    sort: string;
  },
  unrestricted: boolean,
): boolean {
  return (
    unrestricted &&
    !qp.q &&
    qp.vendor_id === undefined &&
    qp.scope_id === undefined &&
    !qp.type &&
    !qp.risk &&
    !qp.source &&
    qp.sort in SUMMARY_SORT
  );
}

/**
 * 把调用方给的 host 列表裁剪成「在可见 SRC 里确实有资产」的那些。
 *
 * /api/asset-library/stats 收的是客户端自带的 host 数组，不裁剪的话，受限账号随便填
 * 别家的 host 就能拿到它的路径数/JS 数/规则命中数 —— 这些计数本身就是情报。
 */
async function visibleHosts(hosts: string[], ids: number[] | null): Promise<string[]> {
  if (ids === null) return hosts;
  if (!ids.length || !hosts.length) return [];
  const ok = new Set<string>();
  const scope = vendorScopeSql(ids, '');
  for (const group of chunked(hosts, RULE_MATCH_CHUNK)) {
    const rows = (await db
      .prepare(
        `SELECT DISTINCT host FROM assets_visible
        WHERE host IN (${group.map(() => '?').join(',')}) AND ${scope.sql}`,
      )
      .all(...group, ...scope.params)) as Array<{ host: string }>;
    for (const row of rows) ok.add(row.host);
  }
  return hosts.filter((host) => ok.has(host));
}

function parseJson(value: unknown): any {
  if (typeof value !== 'string') return value;
  try {
    return JSON.parse(value);
  } catch {
    return value;
  }
}

// 一次 IN 列表塞多少个值。host 最多 200(size 上限)，asset_id 才可能上千。
const RULE_MATCH_CHUNK = 400;

function chunked<T>(items: T[], size: number): T[][] {
  const out: T[][] = [];
  for (let i = 0; i < items.length; i += size) out.push(items.slice(i, i + size));
  return out;
}

/**
 * 本页每个 host 的 HaE 规则命中数（键为小写 host）。
 *
 * 为什么不写成 SQL：hae_rule_matches 已 693 万行，assets 平均行宽 3.8KB（raw 占大头），
 * 整库 21GB 远超机器可用 page cache。只要查询需要索引之外的列就得回表，而回表是散落的
 * 随机页读 —— 同样 10882 行命中，`SELECT id` 走覆盖索引 67.6ms，多取一个 asset_id
 * 变成 21.7s（321 倍），`WHERE asset_id IN` 那条更是 120.8ms → 110.2s（912 倍）。
 * 重复执行不会变快（工作集装不进缓存），所以这不是冷启动问题，只能靠「不回表」解决。
 *
 * 于是这里只发「取的列全在索引里」的查询，归组放到 JS。归属口径与原先的 SQL 一致：
 * 一条命中算给 lower(COALESCE(NULLIF(资产.host,''), 命中自带的 host))。
 *
 * 拆成两组互不相交的命中，可以直接累加，不需要 DISTINCT：
 *   A. asset_id 属于本页 host 的资产 —— 归该资产的 host；
 *   B. 自带 host 命中本页、且 asset_id 不属于本页资产 —— 仅当它回落到自带 host 时才算。
 */
// Match JS String.trim() for legacy whitespace-only asset hosts.
export async function ruleMatchCountsByHost(hosts: string[]): Promise<Map<string, number>> {
  if(!hosts.some(host=>host.trim()==='')){
    const stored=await storedRuleMatchCounts(hosts);
    if(stored)return stored;
  }
  const counts = new Map<string, number>();
  for (const group of chunked([...new Set(hosts)], RULE_MATCH_CHUNK)) {
    const rows = (await db
      .prepare(
        `WITH requested(host) AS (SELECT value FROM json_each(?)),
      page(host) AS (VALUES ${group.map(() => '(?)').join(',')}),
      page_assets AS MATERIALIZED (
        SELECT a.id,a.host FROM page p CROSS JOIN LATERAL (
          SELECT a.id,a.host FROM assets_visible a WHERE a.host=p.host OFFSET 0
        ) a
      ), linked AS (
        SELECT a.host,COUNT(*) c FROM page_assets a
        JOIN hae_rule_matches m ON m.asset_id=a.id GROUP BY a.host
      ), fallback_rows AS MATERIALIZED (
        SELECT p.host,m.asset_id,m.c FROM page p CROSS JOIN LATERAL (
          SELECT m.asset_id,COUNT(*) c FROM hae_rule_matches m WHERE m.host=p.host
          AND NOT EXISTS (SELECT 1 FROM page_assets present WHERE present.id=m.asset_id)
          GROUP BY m.asset_id OFFSET 0
        ) m
      ), fallback AS (
        SELECT r.host,SUM(r.c) c FROM fallback_rows r
        LEFT JOIN LATERAL (
          SELECT 1 present FROM assets_visible ax WHERE ax.id=r.asset_id OFFSET 0
        ) parent ON true
        LEFT JOIN LATERAL (
          SELECT 1 eligible FROM assets_visible ax WHERE ax.id=r.asset_id
          AND (ax.host IS NULL OR btrim(ax.host,?)='')
          AND ${hosts.some(host=>host.trim()==='')
            ? '(ax.host IS NULL OR NOT EXISTS(SELECT 1 FROM requested p WHERE p.host=ax.host))'
            : '1=1'} OFFSET 0
        ) missing ON parent.present IS NOT NULL
        WHERE parent.present IS NULL OR missing.eligible IS NOT NULL
        GROUP BY r.host
      ) SELECT p.host,COALESCE(l.c,0) linked,COALESCE(f.c,0) fallback FROM page p
        LEFT JOIN linked l ON l.host=p.host LEFT JOIN fallback f ON f.host=p.host`,
      )
      .all(JSON.stringify(hosts), ...group, JS_TRIM_WHITESPACE)) as Array<{
      host: string;
      linked: number;
      fallback: number;
    }>;
    for (const row of rows) {
      const amount = Number(row.linked) + Number(row.fallback);
      if (!amount) continue;
      const key = row.host.toLowerCase();
      counts.set(key, (counts.get(key) ?? 0) + amount);
    }
  }
  return counts;
}

function decorateSummary(row: any) {
  if (!row) return row;
  row.tags = parseJson(row.tags);
  row.frameworks = parseJson(row.frameworks);
  return row;
}

// 深采会把页面引用的 JS/CSS 也登记成资产，而这些文件当不了一个 host 的门面：它们没有
// 标题，body_size 又是文件本身的大小 —— 选中后整行显示成「3.2MB、无标题」，实际那只是
// 一个 aws-sdk.min.js，站点首页才 7KB。原先几档打平后按 id 兜底，深采后入库的静态文件
// id 更大必赢，生产上 10.1% 的 host(10594/105205) 因此显示错了东西。
// 这里按扩展名降权。URL 可能带查询串(app.css?v=1)，先截到 '?' 再比后缀；
// LIKE 在 SQLite 里对 ASCII 大小写不敏感，'.CSS' 一样能匹配，不必再套 lower()。
// 源头已在 Ghost 侧堵住(pkg/assetx/convert.go 的 IsStaticAssetPage 不再上报 CSS/图片/字体)，
// 这一档管的是存量数据，以及仍然照旧上报的 JS。
// 一个 host 下挑一条最有代表性的资产：先要是个真页面而不是文件，然后风险高的优先，
// 再往下是有标题的、有 URL 的、状态码正常的、最近见过的。
//
// 「不是文件」必须排在风险之前：深采出来的 JS 里有密钥命中，会被 HaE 触发器提级成
// critical(生产上 222.sou.com 的 aws-sdk.js 就是)，风险若排第一档，这些文件照样会顶掉首页。
// 而列表里那一列风险等级取自 step1 的 MAX 聚合(g.risk_score)、不是这条代表资产 ——
// 选首页当门面，那一行照样显示 critical，一点信息都不少；具体是哪个文件出问题，
// 详情页的规则命中列表里看得到，不该拿列表的标题和体积去换。
const PRIMARY_ASSET_JOIN_SQL = `
  JOIN assets_visible p ON p.id=(
    SELECT px.id FROM assets_visible px WHERE px.host=g.host
    ORDER BY ${primaryAssetOrderSql('px')}
    LIMIT 1
  )`;

export type LibraryStatRow = {
  host: string;
  path_count: number;
  external_count: number;
  javascript_count: number;
  rule_match_count: number;
};

// 三个明细表的按 host 去重计数。每条都由 page 驱动，只碰本页这几十个 host。
const PATH_COUNT_SQL = `
  SELECT a.host AS host, COUNT(DISTINCT ap.path) AS c
  FROM asset_paths ap JOIN assets_visible a ON a.id=ap.asset_id JOIN page m ON m.host=a.host
  GROUP BY a.host`;
const EXTERNAL_COUNT_SQL = `
  SELECT m.host AS host, (
    SELECT COUNT(DISTINCT eu.url) FROM assets_visible a
    JOIN external_urls eu ON eu.asset_id=a.id WHERE a.host=m.host
  ) AS c FROM page m`;
const JAVASCRIPT_COUNT_SQL = `
  SELECT m.host AS host, (
    SELECT COUNT(DISTINCT aj.url) FROM assets_visible a
    JOIN asset_javascript aj ON aj.asset_id=a.id
    WHERE a.host=m.host AND aj.is_key=1
  ) AS c FROM page m`;
// 老数据没有结构化路径时，路径数回落成「匹配行里的 DISTINCT url」。过滤条件必须带上，
// 否则筛选后的页面显示的是全量口径。
const LEGACY_PATH_COUNT_SQL = (matchedWhere: string) => `
  SELECT a.host AS host,
    COUNT(DISTINCT CASE WHEN a.url IS NOT NULL AND trim(a.url)<>'' THEN a.url END) AS c
  FROM assets_visible a JOIN page m ON m.host=a.host
  WHERE ${matchedWhere}
  GROUP BY a.host`;
// 没有结构化外链记录时，回落到「同主域下其它 host 的 URL 数」，主域取代表资产的 domain。
const EXTERNAL_FALLBACK_SQL = externalFallbackSql(PRIMARY_ASSET_JOIN_SQL);

/** 跑一条 `WITH page(host) AS (VALUES ...)` 形状的计数查询，返回 host → 计数。 */
async function countByHost(
  hosts: string[],
  sql: string,
  extraParams: any[] = [],
): Promise<Map<string, number>> {
  const counts = new Map<string, number>();
  for (const group of chunked(hosts, RULE_MATCH_CHUNK)) {
    const rows = (await db
      .prepare(`WITH page(host) AS (VALUES ${group.map(() => '(?)').join(',')}) ${sql}`)
      .all(...group, ...extraParams)) as Array<{ host: string; c: number }>;
    for (const row of rows) counts.set(row.host, Number(row.c));
  }
  return counts;
}

/**
 * 本页 host 的四个统计列。列表(stats=full)与 /api/asset-library/stats 都走这里，
 * 保证延迟补上来的数与一次性加载的完全一致。
 *
 * 每个 COUNT(DISTINCT) 单独发一条语句，不能像原先那样并列成同一条 SQL 的三个 CTE：
 * 每个 DISTINCT 都要一棵临时 B 树，同一条语句里三棵同时存在，而容器是 read_only、
 * tmpfs /tmp 只有 64MB —— 路径最多的那一页(30 个 host、67.7 万条 asset_paths、
 * path 合计 18.2MB)实测直接 SQLITE_FULL，「按路径数排序」整页 500。拆开后每条
 * 单独跑分别是 1001ms / 971ms / 286ms，都能过，合计还比原来快。
 *
 * legacyPathCounts 由列表路径传入(step1 聚合时顺带算出来了)，stats 接口不传、自己查。
 */
export async function libraryStats(
  hosts: string[],
  matchedWhere: string,
  filterParams: any[],
  legacyPathCounts?: Map<string, number>,
  reuseHostSummary = false,
): Promise<LibraryStatRow[]> {
  if (!hosts.length) return [];
  if (!reuseHostSummary) {
    // Filtered and vendor-limited views cannot reuse global per-host counts:
    // two vendors may own different asset records for the same hostname.
    const output:LibraryStatRow[]=[];
    for(const group of chunked(hosts,RULE_MATCH_CHUNK)) {
      const rows=await db.prepare(`WITH page(host) AS (VALUES ${group.map(()=> '(?)').join(',')}),
        matched AS MATERIALIZED (SELECT a.id,a.host,a.url FROM assets_visible a JOIN page p ON p.host=a.host WHERE ${matchedWhere})
        SELECT p.host,
          COALESCE(NULLIF((SELECT count(DISTINCT ap.path) FROM asset_paths ap JOIN matched m ON m.id=ap.asset_id WHERE m.host=p.host),0),
            (SELECT count(DISTINCT m.url) FROM matched m WHERE m.host=p.host AND m.url IS NOT NULL AND trim(m.url)<>'')) path_count,
          (SELECT count(DISTINCT e.url) FROM external_urls e JOIN matched m ON m.id=e.asset_id WHERE m.host=p.host) external_count,
          (SELECT count(*) FROM asset_javascript j JOIN matched m ON m.id=j.asset_id WHERE m.host=p.host AND j.is_key=1) javascript_count,
          (SELECT count(*) FROM hae_rule_matches r JOIN matched m ON m.id=r.asset_id WHERE m.host=p.host) rule_match_count
        FROM page p`).all(...group,...filterParams);
      output.push(...rows as LibraryStatRow[]);
    }
    return output;
  }
  const summaryPaths = new Map<string, number>();
  if (
    reuseHostSummary &&
    (await db.prepare("SELECT 1 FROM host_summary_state WHERE key='path_count_v1'").get())
  ) {
    // Only the unrestricted, unfiltered view has the same counting semantics.
    // Check each displayed host's dirty flag so concurrent ingest never serves
    // an outdated summary and other dirty hosts do not force this page to rescan.
    for (const group of chunked(hosts, RULE_MATCH_CHUNK)) {
      const rows = (await db
        .prepare(
          `SELECT hs.host,hs.path_count FROM host_summary hs
        WHERE hs.host IN (${sqlPlaceholders(group)})
          AND NOT EXISTS (SELECT 1 FROM host_summary_dirty hd WHERE hd.host=hs.host)`,
        )
        .all(...group)) as Array<{ host: string; path_count: number }>;
      for (const row of rows) summaryPaths.set(row.host, Number(row.path_count));
    }
  }
  const paths = await countByHost(
    hosts.filter((host) => !summaryPaths.has(host)),
    PATH_COUNT_SQL,
  );
  const stored = await storedLibraryCounts(hosts);
  const liveHosts = hosts.filter((host) => !stored.has(host));
  const javascript = await countByHost(liveHosts, JAVASCRIPT_COUNT_SQL);
  const external = await countByHost(liveHosts, EXTERNAL_COUNT_SQL);
  for (const [host, value] of stored) {
    javascript.set(host, value.javascript_count);
    external.set(host, value.external_count);
  }
  // Scalar counts return zero for missing children; the old grouped query
  // omitted those hosts. Preserve the same-domain legacy fallback exactly.
  for (const [host, count] of external) if (count === 0) external.delete(host);
  const needLegacy = hosts.filter((host) => !summaryPaths.has(host) && !paths.has(host));
  const legacy =
    legacyPathCounts ??
    (await countByHost(needLegacy, LEGACY_PATH_COUNT_SQL(matchedWhere), filterParams));

  // 结构化外链缺失的 host 才需要回落，正常数据里这批很小，没有就整条查询都省了。
  const needFallback = hosts.filter((host) => !external.has(host));
  const fallback = needFallback.length
    ? await countByHost(needFallback, EXTERNAL_FALLBACK_SQL)
    : new Map<string, number>();

  const ruleMatches = await ruleMatchCountsByHost(hosts);
  return hosts.map((host) => ({
    host,
    path_count: summaryPaths.get(host) ?? paths.get(host) ?? legacy.get(host) ?? 0,
    external_count: external.get(host) ?? fallback.get(host) ?? 0,
    javascript_count: javascript.get(host) ?? 0,
    rule_match_count: ruleMatches.get(host.toLowerCase()) ?? 0,
  }));
}

export default async function libraryRoutes(app: FastifyInstance) {
  if (isMainThread) return await libraryProxyRoutes(app);
  app.get('/api/asset-library', { preHandler: requireAuth }, queryAssetLibrary);

  // 列表 stats=defer 时的第二段。只认 host 列表，不做分页/排序，因此不碰 host_summary、
  // 也不做 GROUP BY 全表 —— 拿到本页 host 就能立刻开算，与首屏那次请求互不阻塞。
  // 过滤条件要原样带回来：legacy_path_count 的回落值是「匹配行里的 DISTINCT url」，
  // 不带条件算出来的是全部资产的，跟一次性加载的口径就不一样了。
  app.post('/api/asset-library/stats', { preHandler: requireAuth }, queryLibraryStats);

  app.get('/api/asset-library/:host', { preHandler: requireAuth }, queryLibraryHost);
}

function decorateAsset(row: Record<string, any>) {
  for (const key of ['frameworks', 'tags', 'cert', 'extra', 'raw']) row[key] = parseJson(row[key]);
  return row;
}

function arrayValue(value: unknown): unknown[] {
  return Array.isArray(value) ? value : [];
}

function unionStrings(values: unknown[]): string[] {
  return [
    ...new Set(
      values
        .map(String)
        .map((value) => value.trim())
        .filter(Boolean),
    ),
  ];
}

function firstValue(rows: Array<Record<string, any>>, key: string): any {
  for (const row of rows) {
    if (row[key] !== null && row[key] !== undefined && row[key] !== '') return row[key];
  }
  return null;
}

function highestRisk(risks: unknown[]): string {
  return risks
    .map(String)
    .reduce(
      (highest, risk) => ((RISK_WEIGHT[risk] ?? 0) > (RISK_WEIGHT[highest] ?? 0) ? risk : highest),
      'info',
    );
}

function sqlPlaceholders(values: unknown[]): string {
  return values.map(() => '?').join(',');
}

function minTime(values: unknown[]): string | null {
  const times = values
    .map(String)
    .filter((value) => value && value !== 'null' && value !== 'undefined');
  return times.length ? times.reduce((first, value) => (value < first ? value : first)) : null;
}

function maxTime(values: unknown[]): string | null {
  const times = values
    .map(String)
    .filter((value) => value && value !== 'null' && value !== 'undefined');
  return times.length ? times.reduce((last, value) => (value > last ? value : last)) : null;
}

async function structuredPaths(assetIds: number[]): Promise<Array<Record<string, any>>> {
  return (
    (await db
      .prepare(
        `
    SELECT id,asset_id,source,url,path,query_string,status_code,title,body_size,risk,
      first_seen,last_seen,seen_count,metadata
    FROM asset_paths WHERE asset_id IN (${sqlPlaceholders(assetIds)})
    ORDER BY last_seen DESC,id DESC LIMIT 1000
  `,
      )
      .all(...assetIds)) as Array<Record<string, any>>
  ).map((row) => ({
    ...row,
    metadata: parseJson(row.metadata),
  }));
}

async function structuredJavascript(assetIds: number[]): Promise<Array<Record<string, any>>> {
  const rows = (await db
    .prepare(
      `
    SELECT id,asset_id,source,url,host,file_name,kind,is_key,key_score,reasons,size,noise_reason,
      content_hash,sourcemap_url,endpoint_count,metadata,first_seen,last_seen,seen_count
    FROM asset_javascript
    WHERE asset_id IN (${sqlPlaceholders(assetIds)})
    ORDER BY is_key DESC,key_score DESC,last_seen DESC,id DESC
    LIMIT 500
  `,
    )
    .all(...assetIds)) as Array<Record<string, any>>;
  if (!rows.length) return [];

  const javascriptIds = rows.map((row) => Number(row.id));
  const versions = (await db
    .prepare(
      `
    SELECT id,javascript_id,content_hash,size,observed_at,metadata
    FROM asset_javascript_versions
    WHERE javascript_id IN (${sqlPlaceholders(javascriptIds)})
    ORDER BY observed_at DESC,id DESC
  `,
    )
    .all(...javascriptIds)) as Array<Record<string, any>>;
  const versionsByJavascript = new Map<number, Array<Record<string, any>>>();
  for (const version of versions) {
    const javascriptId = Number(version.javascript_id);
    const list = versionsByJavascript.get(javascriptId) || [];
    list.push({ ...version, metadata: parseJson(version.metadata) });
    versionsByJavascript.set(javascriptId, list);
  }

  return rows.map((row) => ({
    ...row,
    is_key: Boolean(row.is_key),
    key_score: Number(row.key_score || 0),
    endpoint_count: Number(row.endpoint_count || 0),
    seen_count: Number(row.seen_count || 0),
    reasons: parseJson(row.reasons) || [],
    metadata: parseJson(row.metadata),
    versions: versionsByJavascript.get(Number(row.id)) || [],
  }));
}

function mergePaths(
  structured: Array<Record<string, any>>,
  legacy: Array<Record<string, any>>,
): Array<Record<string, any>> {
  const out = new Map<string, Record<string, any>>();
  for (const row of legacy) out.set(String(row.url || row.path), row);
  for (const row of structured)
    out.set(String(row.url || `${row.path}?${row.query_string || ''}`), row);
  return [...out.values()].sort((a, b) => String(a.path).localeCompare(String(b.path)));
}

type FactCategory = 'service' | 'technology' | 'dns' | 'certificate';
type FactEntry = {
  id?: number;
  asset_id?: number;
  kind: FactCategory;
  name: string;
  value: unknown;
  metadata: unknown;
  source: string;
  first_seen: string | null;
  last_seen: string | null;
  seen_count: number;
};

async function structuredFacts(assetIds: number[]): Promise<Record<FactCategory, FactEntry[]>> {
  const grouped: Record<FactCategory, FactEntry[]> = {
    service: [],
    technology: [],
    dns: [],
    certificate: [],
  };
  const rows = (await db
    .prepare(
      `
    SELECT id,asset_id,source,category,fact_key,fact_value,metadata,first_seen,last_seen,seen_count
    FROM asset_facts WHERE asset_id IN (${sqlPlaceholders(assetIds)})
    ORDER BY last_seen DESC,id DESC LIMIT 2000
  `,
    )
    .all(...assetIds)) as Array<Record<string, any>>;
  for (const row of rows) {
    const kind = row.category as FactCategory;
    if (!grouped[kind]) continue;
    grouped[kind].push({
      id: Number(row.id),
      asset_id: Number(row.asset_id),
      kind,
      name: String(row.fact_key),
      value: parseJson(row.fact_value),
      metadata: parseJson(row.metadata),
      source: String(row.source || ''),
      first_seen: row.first_seen,
      last_seen: row.last_seen,
      seen_count: Number(row.seen_count || 0),
    });
  }
  return grouped;
}

function fallbackServices(rows: Array<Record<string, any>>): FactEntry[] {
  const out = new Map<string, FactEntry>();
  for (const row of rows) {
    if (row.port === null && row.type !== 'service') continue;
    const name = `${row.protocol || 'tcp'}/${row.port ?? 'unknown'}`;
    const key = `${row.ip || row.host}|${name}`;
    if (!out.has(key))
      out.set(key, {
        kind: 'service',
        name,
        value: row.server || row.title || null,
        metadata: { host: row.host, ip: row.ip, port: row.port, protocol: row.protocol },
        source: row.source,
        first_seen: row.first_seen,
        last_seen: row.last_seen,
        seen_count: 1,
      });
  }
  return [...out.values()];
}

function fallbackDnsRecords(rows: Array<Record<string, any>>): FactEntry[] {
  const out = new Map<string, FactEntry>();
  const add = (name: string, value: string, row: Record<string, any>) => {
    const key = `${name}|${value}`;
    if (!out.has(key))
      out.set(key, {
        kind: 'dns',
        name,
        value,
        metadata: { host: row.host },
        source: row.source,
        first_seen: row.first_seen,
        last_seen: row.last_seen,
        seen_count: 1,
      });
  };
  for (const row of rows) {
    if (row.ip) add('A/AAAA', String(row.ip), row);
    if (row.cname) add('CNAME', String(row.cname), row);
  }
  return [...out.values()];
}

function fallbackCertificates(rows: Array<Record<string, any>>): FactEntry[] {
  const out: FactEntry[] = [];
  const seen = new Set<string>();
  for (const row of rows) {
    if (!row.cert) continue;
    const value = row.cert;
    const key = JSON.stringify(value);
    if (seen.has(key)) continue;
    seen.add(key);
    out.push({
      kind: 'certificate',
      name: 'TLS certificate',
      value,
      metadata: { host: row.host, port: row.port },
      source: row.source,
      first_seen: row.first_seen,
      last_seen: row.last_seen,
      seen_count: 1,
    });
  }
  return out;
}

function fallbackTechnologies(rows: Array<Record<string, any>>): FactEntry[] {
  const out = new Map<string, FactEntry>();
  for (const row of rows) {
    const names = [
      ...arrayValue(row.frameworks).map(String),
      ...(row.server ? [String(row.server)] : []),
    ];
    for (const name of names) {
      if (!name.trim() || out.has(name)) continue;
      out.set(name, {
        kind: 'technology',
        name,
        value: name,
        metadata: null,
        source: row.source,
        first_seen: row.first_seen,
        last_seen: row.last_seen,
        seen_count: 1,
      });
    }
  }
  return [...out.values()];
}

function mergeFactEntries(
  primary: FactEntry[],
  fallback: FactEntry[],
  byValue = false,
): FactEntry[] {
  const out = new Map<string, FactEntry>();
  for (const item of [...fallback, ...primary]) {
    const value = JSON.stringify(item.value).toLowerCase();
    const name = item.name.toLowerCase();
    out.set(byValue ? `${item.kind}|${value}` : `${item.kind}|${name}|${value}`, item);
  }
  return [...out.values()];
}

type SourceEntry = {
  source: string;
  first_seen: string;
  last_seen: string;
  seen_count: number;
  last_task_id: number | null;
};

async function structuredSources(
  assetIds: number[],
  rows: Array<Record<string, any>>,
): Promise<SourceEntry[]> {
  const stored = (await db
    .prepare(
      `
    SELECT source,MIN(first_seen) AS first_seen,MAX(last_seen) AS last_seen,
      SUM(seen_count) AS seen_count,MAX(last_task_id) AS last_task_id
    FROM asset_sources WHERE asset_id IN (${sqlPlaceholders(assetIds)})
    GROUP BY source ORDER BY last_seen DESC
  `,
    )
    .all(...assetIds)) as Array<Record<string, any>>;
  if (stored.length)
    return stored.map((row) => ({
      source: String(row.source),
      first_seen: String(row.first_seen),
      last_seen: String(row.last_seen),
      seen_count: Number(row.seen_count || 0),
      last_task_id: row.last_task_id === null ? null : Number(row.last_task_id),
    }));

  const fallback = new Map<
    string,
    {
      source: string;
      first_seen: string;
      last_seen: string;
      seen_count: number;
      last_task_id: number | null;
    }
  >();
  for (const row of rows) {
    const source = String(row.source || 'unknown');
    const current = fallback.get(source);
    if (current) {
      current.first_seen = String(minTime([current.first_seen, row.first_seen]));
      current.last_seen = String(maxTime([current.last_seen, row.last_seen]));
      current.seen_count += 1;
    } else {
      fallback.set(source, {
        source,
        first_seen: row.first_seen,
        last_seen: row.last_seen,
        seen_count: 1,
        last_task_id: row.task_id ?? null,
      });
    }
  }
  return [...fallback.values()].sort((a, b) => b.last_seen.localeCompare(a.last_seen));
}

async function structuredObservations(assetIds: number[]): Promise<Array<Record<string, any>>> {
  return (
    (await db
      .prepare(
        `
    SELECT id,asset_id,source,task_id,observed_at,content_hash,title,status_code,body_size,ip,
      port,protocol,server,risk,frameworks,cname,cert,tags,metadata,raw
    FROM asset_observations WHERE asset_id IN (${sqlPlaceholders(assetIds)})
    ORDER BY observed_at DESC,id DESC LIMIT 200
  `,
      )
      .all(...assetIds)) as Array<Record<string, any>>
  ).map((row) => {
    for (const key of ['frameworks', 'cert', 'tags', 'metadata', 'raw'])
      row[key] = parseJson(row[key]);
    return row;
  });
}

async function structuredChanges(assetIds: number[]): Promise<Array<Record<string, any>>> {
  return (
    (await db
      .prepare(
        `
    WITH owners AS (SELECT value::bigint AS asset_id FROM json_each(?))
    SELECT c.* FROM owners o CROSS JOIN LATERAL (
      SELECT id,asset_id,observation_id,source,field_name,old_value,new_value,detected_at
      FROM asset_changes WHERE asset_id=o.asset_id
      ORDER BY detected_at DESC NULLS FIRST,id DESC NULLS FIRST LIMIT 300
    ) c ORDER BY c.detected_at DESC,c.id DESC LIMIT 300
  `,
      )
      .all(JSON.stringify(assetIds))) as Array<Record<string, any>>
  ).map((row) => ({
    ...row,
    old_value: parseJson(row.old_value),
    new_value: parseJson(row.new_value),
  }));
}

function buildRawSamples(
  observations: Array<Record<string, any>>,
  rows: Array<Record<string, any>>,
): Array<Record<string, any>> {
  const samples: Array<Record<string, any>> = [];
  const seen = new Set<string>();
  const add = (sample: Record<string, any>, raw: unknown) => {
    if (raw === null || raw === undefined || samples.length >= 12) return;
    let serialized: string;
    try {
      serialized = JSON.stringify(raw);
    } catch {
      return;
    }
    if (!serialized || serialized === '{}' || seen.has(serialized)) return;
    seen.add(serialized);
    samples.push({
      ...sample,
      raw:
        serialized.length <= 65_536
          ? raw
          : { truncated: true, preview: serialized.slice(0, 65_536) },
    });
  };
  for (const observation of observations) {
    add(
      {
        asset_id: observation.asset_id,
        observation_id: observation.id,
        source: observation.source,
        observed_at: observation.observed_at,
      },
      observation.raw,
    );
  }
  for (const row of rows) {
    add({ asset_id: row.id, source: row.source, observed_at: row.last_seen }, row.raw);
  }
  return samples;
}

function buildPaths(rows: Array<Record<string, any>>, host: string) {
  const paths = new Map<string, Record<string, any>>();
  for (const row of rows) {
    if (!row.url) continue;
    try {
      const url = new URL(String(row.url));
      if (url.hostname.toLowerCase() !== host) continue;
      const path = `${url.pathname || '/'}${url.search}`;
      const previous = paths.get(path);
      if (
        !previous ||
        (RISK_WEIGHT[row.risk] ?? 0) > (RISK_WEIGHT[previous.risk] ?? 0) ||
        row.last_seen > previous.last_seen
      ) {
        paths.set(path, {
          path,
          url: url.toString(),
          status_code: row.status_code,
          title: row.title,
          body_size: row.body_size,
          risk: row.risk,
          source: row.source,
          last_seen: row.last_seen,
        });
      }
    } catch {
      /* ignore malformed legacy URLs */
    }
  }
  return [...paths.values()].sort((a, b) => a.path.localeCompare(b.path));
}

type ExternalEntry = {
  url: string;
  relation: 'same_domain' | 'external';
  sources: Set<string>;
  host?: string | null;
  first_seen?: string | null;
  last_seen?: string | null;
  seen_count?: number;
  metadata?: unknown;
};

async function structuredExternalUrls(assetIds: number[]): Promise<Map<string, ExternalEntry>> {
  const out = new Map<string, ExternalEntry>();
  const rows = (await db
    .prepare(
      `
    SELECT url,host,relation,source,first_seen,last_seen,seen_count,metadata
    FROM external_urls WHERE asset_id IN (${sqlPlaceholders(assetIds)})
    ORDER BY last_seen DESC,id DESC LIMIT 1000
  `,
    )
    .all(...assetIds)) as Array<Record<string, any>>;
  for (const row of rows) {
    const current = out.get(row.url);
    if (current) {
      current.sources.add(String(row.source || ''));
      current.first_seen = minTime([current.first_seen, row.first_seen]);
      current.last_seen = maxTime([current.last_seen, row.last_seen]);
      current.seen_count = Number(current.seen_count || 0) + Number(row.seen_count || 0);
    } else {
      out.set(row.url, {
        url: row.url,
        host: row.host,
        relation: row.relation === 'same_domain' ? 'same_domain' : 'external',
        sources: new Set([String(row.source || '')].filter(Boolean)),
        first_seen: row.first_seen,
        last_seen: row.last_seen,
        seen_count: Number(row.seen_count || 0),
        metadata: parseJson(row.metadata),
      });
    }
  }
  return out;
}

function mergeExternalUrls(
  structured: Map<string, ExternalEntry>,
  legacy: Map<string, ExternalEntry>,
): Map<string, ExternalEntry> {
  const out = new Map(legacy);
  for (const [url, item] of structured) {
    const current = out.get(url);
    if (current) {
      for (const source of item.sources) current.sources.add(source);
      out.set(url, { ...current, ...item, sources: current.sources });
    } else {
      out.set(url, item);
    }
  }
  return out;
}

function buildExternalUrls(
  rows: Array<Record<string, any>>,
  primary: Record<string, any>,
): Map<string, ExternalEntry> {
  const out = new Map<string, ExternalEntry>();
  for (const row of rows) {
    const found = new Set<string>();
    collectUrls(row.extra, found);
    collectUrls(row.raw, found);
    for (const url of found) addExternalUrl(out, url, row.source, primary);
  }
  return out;
}

function collectUrls(value: unknown, output: Set<string>, depth = 0): void {
  if (depth > 6 || output.size >= 500 || value === null || value === undefined) return;
  if (typeof value === 'string') {
    const matches = value.match(/https?:\/\/[^\s"'<>\\]+/gi) || [];
    for (const match of matches) {
      const cleaned = match.replace(/[),.;\]}]+$/, '');
      try {
        output.add(new URL(cleaned).toString());
      } catch {
        /* ignore */
      }
      if (output.size >= 500) break;
    }
    return;
  }
  if (Array.isArray(value)) {
    for (const item of value) collectUrls(item, output, depth + 1);
    return;
  }
  if (typeof value === 'object') {
    for (const item of Object.values(value as Record<string, unknown>))
      collectUrls(item, output, depth + 1);
  }
}

function addExternalUrl(
  output: Map<string, ExternalEntry>,
  value: string,
  source: string,
  primary: Record<string, any>,
): void {
  if (output.size >= 500 || !value) return;
  try {
    const url = new URL(value);
    if (!/^https?:$/.test(url.protocol)) return;
    url.hash = '';
    const normalized = url.toString();
    if (normalized === primary.url) return;
    const relation = sameDomain(url.hostname, primary.host, primary.domain)
      ? 'same_domain'
      : 'external';
    const current = output.get(normalized);
    if (current) current.sources.add(source);
    else
      output.set(normalized, {
        url: normalized,
        relation,
        sources: new Set([source].filter(Boolean)),
      });
  } catch {
    /* ignore malformed URLs */
  }
}

function sameDomain(
  candidateHost: string,
  currentHost: string,
  rootDomain: string | null,
): boolean {
  const candidate = candidateHost.toLowerCase();
  if (candidate === String(currentHost).toLowerCase()) return true;
  return Boolean(rootDomain && (candidate === rootDomain || candidate.endsWith(`.${rootDomain}`)));
}


export async function queryAssetLibrary(req: FastifyRequest) {
  if(!LibraryQuery.parse(req.query||{}).q?.trim()) return queryAssetLibraryInner(req);
  return db.transaction(async()=>{
    await db.exec("SET LOCAL work_mem='64MB'");
    await db.exec("SET LOCAL statement_timeout='15000'");
    return queryAssetLibraryInner(req);
  });
}
async function queryAssetLibraryInner(req:FastifyRequest) {
  const qp = LibraryQuery.parse(req.query || {});
  const scopeIds = await allowedVendorIds(req);
  const { whereSql, params } = assetFilters(qp, vendorScopeSql(scopeIds));
  const matchedWhere = `${whereSql} AND a.host IS NOT NULL AND trim(a.host)<>''`;
  const dir = qp.dir === 'asc' ? 'ASC' : 'DESC';
  const offset = (qp.page - 1) * qp.size;

  type PageRow = {
    host: string;
    risk_score: number;
    last_seen: string | null;
    legacy_path_count: number;
  };
  let total: number;
  let pageRows: PageRow[];

  // 无过滤条件时走 host_summary：COUNT(DISTINCT host) 与 GROUP BY host 都要扫完全表
  // 才能定出结果(LIMIT 无法提前终止，500 万行实测 8.11s)，预聚合后退化成一次索引扫描。
  // ensureHostSummaryFresh() 返回 false 表示脏数据太多(通常是刚做完大批量导入)，
  // 这次仍走下面的实时聚合 —— 结果永远正确，只是慢。
  if (canUseHostSummary(qp, scopeIds === null) && (await ensureHostSummaryFresh())) {
    total = await cached(
      'library:total:summary',
      TOTAL_TTL_MS,
      async () => ((await db.prepare('SELECT COUNT(*) c FROM host_summary').get()) as any).c,
    );
    pageRows = (await db
      .prepare(
        `SELECT host, risk_score, last_seen, legacy_path_count FROM host_summary
       ORDER BY ${summaryOrderSql(qp)}
       LIMIT ? OFFSET ?`,
      )
      .all(qp.size, offset)) as PageRow[];
  } else if (canUseHostSummary(qp, scopeIds === null) && (await dirtyCount()) <= 500) {
    // A handful of pending hosts must not force aggregation of all assets.
    const corrected = await correctedSummaryPage(qp);
    total = Number(corrected.total);
    pageRows = corrected.items as PageRow[];
  } else {
    // Materialize the matching projection once. Count and page share the same
    // MVCC statement snapshot, including empty/out-of-range pages.
    const needsUrls = qp.stats !== 'defer' || qp.sort === 'path_count';
    const groupedRisk = RISK_SCORE_SQL.replace(/\ba\./g, 'm.');
    const legacy = needsUrls
      ? "COUNT(DISTINCT CASE WHEN m.url IS NOT NULL AND trim(m.url)<>'' THEN m.url END)"
      : '0';
    const paths =
      qp.sort === 'path_count'
        ? `,paths AS (
   SELECT m.host,COUNT(DISTINCT ap.path) path_count FROM matched m JOIN asset_paths ap ON ap.asset_id=m.id GROUP BY m.host
  )`
        : '';
    const joinPaths = qp.sort === 'path_count' ? 'LEFT JOIN paths ps ON ps.host=g.host' : '';
    const sort =
      qp.sort === 'path_count'
        ? 'COALESCE(ps.path_count,g.legacy_path_count)'
        : `g.${STEP1_SORT[qp.sort]}`;
    const sql = `WITH matched AS MATERIALIZED (
   SELECT ${qp.sort==='path_count'?'a.id':'NULL::bigint AS id'},a.host,a.risk,a.last_seen,${needsUrls ? 'a.url' : 'NULL::text AS url'}
   FROM assets_visible a WHERE ${matchedWhere}
  ),grouped AS MATERIALIZED (
   SELECT m.host,MAX(${groupedRisk}) risk_score,MAX(m.last_seen) last_seen,${legacy} legacy_path_count
   FROM matched m GROUP BY m.host
  )${paths},selected AS (
   SELECT g.host,g.risk_score,g.last_seen,g.legacy_path_count,
     row_number() OVER (ORDER BY ${sort} ${dir},g.host ASC) AS ord
   FROM grouped g ${joinPaths}
   ORDER BY ${sort} ${dir},g.host ASC LIMIT ? OFFSET ?
  )
  SELECT (SELECT COUNT(*) FROM grouped) total,
   COALESCE((SELECT jsonb_agg(row_to_json(selected) ORDER BY selected.ord) FROM selected),'[]'::jsonb) items`;
    const result = await cached(
      `library:filtered-page:${sql}|${JSON.stringify(params)}|${qp.size}|${offset}`,
      PAGE_TTL_MS,
      () => db.prepare(sql).get(...params, qp.size, offset),
    );
    total = Number(result.total);
    pageRows = result.items as PageRow[];
  }

  let items: any[] = [];
  if (pageRows.length) {
    // step1 已经按 ${sort} 排好了本页，step2 只是给这些行补字段。带上序号照抄那个顺序，
    // 就不用在 step2 里重算排序键(path_count 那个键要靠明细表，延迟模式下根本不查)。
    // 四个统计列在 JS 里算好后当字面值塞进 page，SQL 这边两种模式共用同一条语句。
    const stats =
      qp.stats === 'defer'
        ? null
        : new Map(
            (
              await libraryStats(
                pageRows.map((row) => row.host),
                matchedWhere,
                params,
                new Map(pageRows.map((row) => [row.host, row.legacy_path_count])),
                canUseHostSummary(qp, scopeIds === null),
              )
            ).map((row) => [row.host, row]),
          );
    const representativeWhere=matchedWhere.replace(/\ba\./g,'px.');
    const visibleFirstSeen=matchedWhere.replace(/\ba\./g,'ax.');
    const valuesSql = pageRows
      .map(
        () =>
          '(?::text,?::integer,?::text,?::integer,?::integer,?::integer,?::integer,?::integer)',
      )
      .join(',');
    const valuesParams: any[] = [];
    pageRows.forEach((row, index) => {
      // stats=defer 时这四个给 null，前端拿到后再单独请求补齐。
      const stat = stats?.get(row.host);
      valuesParams.push(
        row.host,
        row.risk_score,
        row.last_seen,
        index,
        stat?.path_count ?? null,
        stat?.external_count ?? null,
        stat?.javascript_count ?? null,
        stat?.rule_match_count ?? null,
      );
    });
    // Representative selection is expensive for hosts with many saved URLs.
    // Reuse this page when navigating back; data_version invalidates the worker
    // cache after writes. Include the visibility filter in the key as well.
    const itemDigest = createHash('sha256')
      .update(JSON.stringify([matchedWhere, params, valuesParams]))
      .digest('base64url');
    items = await cached(`library:items:${itemDigest}`, PAGE_TTL_MS, async () =>
      (
        await db
          .prepare(
            `
      WITH page(host,risk_score,last_seen,ord,path_count,external_count,javascript_count,rule_match_count)
        AS (VALUES ${valuesSql})
      SELECT g.host, p.domain, p.url, p.title, p.status_code, p.ip, p.server, p.body_size,
        CASE g.risk_score WHEN 4 THEN 'critical' WHEN 3 THEN 'high' WHEN 2 THEN 'medium' WHEN 1 THEN 'low' ELSE 'info' END AS risk,
        p.tags, p.frameworks, p.source, p.vendor_id, v.name AS vendor_name,
        p.scope_id, s.domain AS scope_domain,
        g.path_count, g.external_count, g.javascript_count, g.rule_match_count,
        CASE WHEN hs.host IS NOT NULL AND ${scopeIds === null} THEN hs.first_seen ELSE
          (SELECT MIN(ax.first_seen) FROM assets_visible ax WHERE ax.host=g.host AND ${visibleFirstSeen})
        END AS first_seen,
        g.last_seen
      FROM page g
      ${PRIMARY_ASSET_JOIN_SQL.replace('WHERE px.host=g.host','WHERE px.host=g.host AND ('+representativeWhere+')')}
      LEFT JOIN host_summary hs ON hs.host=g.host
        AND NOT EXISTS (SELECT 1 FROM host_summary_dirty hd WHERE hd.host=g.host)
      LEFT JOIN vendors v ON v.id=p.vendor_id
      LEFT JOIN scopes s ON s.id=p.scope_id
      ORDER BY g.ord ASC
    `,
          )
          .all(...valuesParams,...params,...params)
      ).map(decorateSummary),
    );
  }
  return { items, total, page: qp.page, size: qp.size };
}


export async function queryLibraryStats(req: FastifyRequest) {
  const body = LibraryStatsBody.parse(req.body || {});
  const scopeIds = await allowedVendorIds(req);
  // host 列表是客户端给的，必须先裁掉不属于自己 SRC 的那些，否则这个接口就是一个
  // 「填别家 host 直接查它情报量」的口子。
  const hosts = await visibleHosts([...new Set(body.hosts)], scopeIds);
  const { whereSql, params } = assetFilters(body, vendorScopeSql(scopeIds));
  const matchedWhere = `${whereSql} AND a.host IS NOT NULL AND trim(a.host)<>''`;

  // 同一页的 host 列表 + 同一组过滤条件，算出来永远是同一份。前端每次翻回这一页都会
  // 重发一次这个请求(四个统计列要扫 asset_paths/external_urls/hae_rule_matches，
  // 规则命中最多的那一页实测几秒)，缓存住之后翻回来就是 0 查询。
  // host 列表最多 200 个、拼进 key 会很长，压成摘要。这里按 hosts 的原始顺序算 ——
  // libraryStats 的返回值是跟着入参顺序排的，排序后再做 key 会让命中的缓存顺序与本次请求不符。
  // 同一页的 host 顺序本来就由 step1 固定，不排序也不影响命中率。
  const digest = createHash('sha1')
    .update(JSON.stringify([hosts, matchedWhere, params]))
    .digest('base64url');
  return await cached(
      `library:stats:${digest}`,
      STATS_TTL_MS,
      async () => {
        const snapshot=canUseHostSummary({ ...body, sort:'risk' },scopeIds===null)?await ruleCountSnapshotInfo():undefined;
        const items=await db.transaction(async () => {
        await db.exec("SET LOCAL jit=off");
        await db.exec("SET LOCAL work_mem='64MB'");
        await db.exec("SET LOCAL statement_timeout='30000'");
        return await libraryStats(
          hosts,
          matchedWhere,
          params,
          undefined,
          canUseHostSummary({ ...body, sort: 'risk' }, scopeIds === null),
        );
        });
        return {items,rule_counts_snapshot:snapshot};
      },
    );
}


export async function queryLibraryHost(req: FastifyRequest, reply: FastifyReply) {
  const host = z
    .string()
    .trim()
    .min(1)
    .max(512)
    .parse((req.params as any).host)
    .toLowerCase();
  const scopeIds = await allowedVendorIds(req);
  // 详情页下面所有的明细（路径/JS/外链/规则命中…）都由这批 rows 的 id 驱动，
  // 在这里收敛一次，下游自动跟着收敛；查不到就是 404，与「host 不存在」同样的回应。
  const scope = vendorScopeSql(scopeIds);
  const rows = (
    await db
      .prepare(
        `
    SELECT a.*, v.name AS vendor_name, s.domain AS scope_domain
    FROM assets_visible a
    LEFT JOIN vendors v ON v.id=a.vendor_id
    LEFT JOIN scopes s ON s.id=a.scope_id
    WHERE lower(a.host)=? AND ${scope.sql}
    ORDER BY ${RISK_SCORE_SQL} DESC,
      CASE WHEN a.url IS NOT NULL THEN 1 ELSE 0 END DESC,
      CASE WHEN a.status_code BETWEEN 200 AND 399 THEN 1 ELSE 0 END DESC,
      a.last_seen DESC, a.id DESC
    LIMIT 5000
  `,
      )
      .all(host, ...scope.params)
  ).map((row) => decorateAsset(row as Record<string, any>));
  if (!rows.length) return reply.code(404).send({ error: 'not found' });

  const primary = rows[0];
  const assetIds = rows.map((row) => Number(row.id));
  const tags = unionStrings(rows.flatMap((row) => arrayValue(row.tags)));
  const frameworks = unionStrings(rows.flatMap((row) => arrayValue(row.frameworks)));
  const paths = mergePaths(await structuredPaths(assetIds), buildPaths(rows, host));
  const externalUrls = mergeExternalUrls(
    await structuredExternalUrls(assetIds),
    buildExternalUrls(rows, primary),
  );

  if (primary.domain) {
    // 同主域下的其它 host 未必同属一个厂商，这里要再挡一次。
    const relatedScope = vendorScopeSql(scopeIds, '');
    const related = (await db
      .prepare(
        `
      SELECT url,source FROM assets_visible
      WHERE domain=? AND host<>? AND url IS NOT NULL AND trim(url)<>''
        AND ${relatedScope.sql}
      ORDER BY last_seen DESC LIMIT 500
    `,
      )
      .all(primary.domain, host, ...relatedScope.params)) as Array<{
      url: string;
      source: string;
    }>;
    for (const row of related) addExternalUrl(externalUrls, row.url, row.source, primary);
  }

  const facts = await structuredFacts(assetIds);
  const services = mergeFactEntries(facts.service, fallbackServices(rows));
  const dnsRecords = mergeFactEntries(facts.dns, fallbackDnsRecords(rows));
  const certificates = mergeFactEntries(facts.certificate, fallbackCertificates(rows));
  const technologies = mergeFactEntries(facts.technology, fallbackTechnologies(rows), true);
  const sources = await structuredSources(assetIds, rows);
  const observations = await structuredObservations(assetIds);
  const changes = await structuredChanges(assetIds);
  const rawSamples = buildRawSamples(observations, rows);
  const javascript = await structuredJavascript(assetIds);
  // 这两个条件写成 `asset_id IN (...) OR (asset_id IS NULL AND lower(host)=?)` 时，
  // SQLite 对 OR 的两侧无法各用一个索引，只能全扫 hae_rule_matches（693 万行、约 2.6GB）：
  // 生产实测 count 34.0s、取列表 34.2s，两条加起来就是详情页那 68s。
  // 拆成两条各自可索引的分支再 UNION 取 id 集合（前者走 idx_hae_rule_matches_asset_time，
  // 后者走 idx_hae_rm_host_lower），同库实测 6.3ms / 8.9ms，结果逐条一致。
  const ruleMatchIdsSql = `
    SELECT id FROM hae_rule_matches WHERE asset_id IN (${sqlPlaceholders(assetIds)})
    UNION
    SELECT id FROM hae_rule_matches WHERE asset_id IS NULL AND lower(host)=?${scopeIds === null ? '' : ' AND 0=1'}`;
  const ruleMatchCount = Number(
    (
      (await db
        .prepare(
          `
    SELECT COUNT(*) AS total FROM (${ruleMatchIdsSql})
  `,
        )
        .get(...assetIds, host)) as { total: number }
    ).total,
  );
  const role = String((req as any).user?.role || 'viewer');
  const ruleMatches = (
    (await db
      .prepare(
        `
    SELECT ${RULE_MATCH_SELECT}
    FROM hae_rule_matches m LEFT JOIN hae_rules r ON r.id=m.rule_id
    WHERE m.id IN (${ruleMatchIdsSql})
    ORDER BY m.observed_at DESC,m.id DESC
    LIMIT 500
  `,
      )
      .all(...assetIds, host)) as Array<Record<string, any>>
  ).map((row) => decorateRuleMatch(row, role));

  const summary = decorateSummary({
    host,
    domain: primary.domain,
    url: firstValue(rows, 'url'),
    title: firstValue(rows, 'title'),
    status_code: firstValue(rows, 'status_code'),
    ip: firstValue(rows, 'ip'),
    server: firstValue(rows, 'server'),
    body_size: firstValue(rows, 'body_size'),
    risk: highestRisk(rows.map((row) => row.risk)),
    tags,
    frameworks,
    source: primary.source,
    vendor_id: primary.vendor_id,
    vendor_name: primary.vendor_name,
    scope_id: primary.scope_id,
    scope_domain: primary.scope_domain,
    path_count: paths.length,
    external_count: externalUrls.size,
    asset_ids: assetIds,
    first_seen: minTime([
      ...rows.map((row) => row.first_seen),
      ...sources.map((item) => item.first_seen),
    ]),
    last_seen: maxTime([
      ...rows.map((row) => row.last_seen),
      ...sources.map((item) => item.last_seen),
    ]),
    observation_count: observations.length,
    change_count: changes.length,
    service_count: services.length,
    javascript_count: javascript.filter((item) => item.is_key).length,
    rule_match_count: ruleMatchCount,
  });

  return {
    summary,
    paths,
    external_urls: [...externalUrls.values()].slice(0, 500).map(({ sources, ...item }) => ({
      ...item,
      source: [...sources].join(', '),
    })),
    services,
    dns_records: dnsRecords,
    certificates,
    technologies,
    javascript,
    rule_matches: ruleMatches,
    sources,
    changes,
    observations: observations.map(({ raw: _raw, ...observation }) => observation),
    raw_samples: rawSamples,
  };
}
