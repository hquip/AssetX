// host_summary 汇总表的维护。表与触发器定义见 schema.sql。
//
// 背景：/api/asset-library 的第一步是 `GROUP BY host ORDER BY MAX(risk_score) DESC LIMIT 30`。
// 聚合值要扫完全部行才能确定，LIMIT 无法提前终止，代价随资产量线性上涨（500 万行实测 8.11s，
// 换 PostgreSQL 同样如此）。把每个 host 的聚合结果物化下来，排序分页就退化成一次索引扫描。
//
// 分工：schema.sql 里的触发器负责在 assets 每次写入时把受影响的 host 记进 host_summary_dirty
// （只记 host，不做聚合 —— MAX/MIN/COUNT(DISTINCT) 在 UPDATE/DELETE 时无法增量维护）；
// 本模块负责把这些脏 host 重新算出来。

import { db, databaseReadOnly } from '../db';

// 必须与 routes/library.ts 的 RISK_SCORE_SQL 一致，否则汇总表算出的排序与回退路径不同。
const RISK_SCORE_SQL =
  "CASE risk WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END";

const LEGACY_PATH_COUNT_SQL =
  "COUNT(DISTINCT CASE WHEN url IS NOT NULL AND trim(url) <> '' THEN url END)";

// 该 host 下 asset_paths 里的去重路径数。相关子查询引用外层的 assets_visible.host（GROUP BY 键），
// 走 idx_assets_host + idx_asset_paths_asset_path(asset_id, path) 两个覆盖索引，不回表。
//
// 没有把 asset_paths 直接 JOIN 进外层 GROUP BY：那样 COUNT(*)/COUNT(DISTINCT url) 会被
// 路径行放大，还得再套一层去重。
const STRUCTURED_PATH_COUNT_SQL = `(
    SELECT COUNT(DISTINCT ap.path)
      FROM asset_paths ap JOIN assets_visible ax ON ax.id = ap.asset_id
     WHERE ax.host = assets_visible.host)`;

const AGGREGATE_COLUMNS = `
  COUNT(*) AS asset_count,
  MAX(${RISK_SCORE_SQL}) AS risk_score,
  MAX(last_seen) AS last_seen,
  MIN(first_seen) AS first_seen,
  ${LEGACY_PATH_COUNT_SQL} AS legacy_path_count,
  COALESCE(NULLIF(${STRUCTURED_PATH_COUNT_SQL}, 0), ${LEGACY_PATH_COUNT_SQL}) AS path_count`;

// 一条 SQL 里一次重算多少个 host。脏 host 用 json_each 整批传进去，靠 GROUP BY 一次算完，
// 而不是逐个 host 跑三条语句 —— 实测（53 万资产的生产库副本）0.0472ms/个 → 0.0191ms/个，
// 快 2.5 倍，代价只是每批多一次 JSON 序列化。
//
// 批再大收益就平了（5000/批是 0.0179ms/个，只快 6%），而单批阻塞时间和临时空间都线性上涨。
const SQL_BATCH = 500;

// 单次请求里最多同步重算多少个 host。超过就回退到实时聚合，把剩下的放到后台，
// 避免大批量导入后第一个访问者替所有人承担几万次重算（node:sqlite 是同步的，会卡住整个进程）。
//
// 加进 path_count 后每 host 成本涨了 3~5 倍（21GB 生产副本实测，纯聚合、热缓存）：
//   随机 host    0.019 → 0.061 ms/host
//   资产最多 500  0.597 → 2.591 ms/host
//   路径最多 500  0.412 → 2.281 ms/host
// 算上 DELETE/INSERT 的写开销，随机分布是 0.295ms/host、尾部 host 是 7.43ms/host。
// 而回退路径（COUNT(DISTINCT host) 153.5ms + step1 sort=risk 692.2ms）约 846ms。
// 于是「刷 N 个划算」的 N 在随机分布下是 2868、在最坏分布下只有 114 —— 差 25 倍，
// 光靠一个个数阈值没法同时兼顾，所以下面再加一道时间预算。
const SYNC_FLUSH_LIMIT = 1000;

// 同步路径的时间预算，在批之间检查。超预算就把剩下的交给后台、本次回退实时聚合。
// 有它才敢把 SYNC_FLUSH_LIMIT 留在 1000：个数阈值挡住「明知刷不完还去试」的情况，
// 时间预算兜住「一批里恰好全是巨型 host」的尾部 —— 最坏也只超出一批的时间，
// 而不是连刷两批 3.7s。250ms 约为回退代价的 1/4：尝试同步失败的代价远小于直接回退。
const SYNC_BUDGET_MS = 250;
// 后台每次占用事件循环的量，之后用 setImmediate 让出。
const BACKGROUND_BATCH = SQL_BATCH * 4;
let backgroundRunning = false;

/** 包一层事务；若外层已在事务中（例如 ingest 的 tx 内）则直接执行，不嵌套。 */
async function inTransaction<T>(fn: () => T | Promise<T>): Promise<T> {
  return await db.transaction(fn);
}

export async function dirtyCount(): Promise<number> {
  return ((await db.prepare('SELECT COUNT(*) c FROM host_summary_dirty').get()) as any).c as number;
}

export async function summaryCount(): Promise<number> {
  return ((await db.prepare('SELECT COUNT(*) c FROM host_summary').get()) as any).c as number;
}

/** One-time audit after installing path-table invalidation triggers. Runs in
 * the maintenance worker, using covering indexes and a consistent read snapshot.
 * Only incorrect summaries are marked dirty; unaffected pages keep their indexes.
 */
export async function calibratePathSummaries(): Promise<void> {
  if (await db.prepare("SELECT 1 FROM host_summary_state WHERE key='path_count_v1'").get()) return;
  const incorrect: string[] = [];
  await db.transaction(async () => {
    const counts = (await db
      .prepare(
        `SELECT a.host,COUNT(DISTINCT ap.path) AS c
      FROM assets_visible a INDEXED BY idx_assets_host
      CROSS JOIN asset_paths ap INDEXED BY idx_asset_paths_asset_path ON ap.asset_id=a.id
      WHERE a.host > '' AND trim(a.host) <> '' GROUP BY a.host`,
      )
      .all()) as Array<{ host: string; c: number }>;
    const paths = new Map(counts.map((row) => [row.host, Number(row.c)]));
    const rows = (await db
      .prepare('SELECT host,path_count,legacy_path_count FROM host_summary')
      .all()) as Array<{ host: string; path_count: number; legacy_path_count: number }>;
    for (const row of rows) {
      if (Number(row.path_count) !== (paths.get(row.host) ?? Number(row.legacy_path_count))) {
        incorrect.push(row.host);
      }
    }
  });
  const mark = db.prepare(`INSERT OR IGNORE INTO host_summary_dirty(host)
    SELECT value FROM json_each(?)`);
  for (let offset = 0; offset < incorrect.length; offset += 500) {
    await mark.run(JSON.stringify(incorrect.slice(offset, offset + 500)));
  }
  await db
    .prepare("INSERT OR IGNORE INTO host_summary_state(key,value) VALUES('path_count_v1',?)")
    .run(new Date().toISOString());
}

/**
 * 重算至多 max 个脏 host，每 SQL_BATCH 个一批。返回实际处理的个数。
 *
 * 每批三条语句，本批的 host 列表用 json_each 整批传入：
 *   1. 删掉这批 host 的旧汇总行
 *   2. 从 assets 重新聚合、写回
 *   3. 清掉脏标记
 * 资产被删光的 host 在第 2 步的 GROUP BY 里不会出现，于是汇总行停在「已删除」状态 —— 正确。
 *
 * budgetMs 只在批之间检查（一批开始了就没法中途停），所以实际耗时最多超出一批。
 * 提前收工不影响正确性：没刷到的 host 脏标记还在，调用方看 pending 决定回退还是继续。
 */
export async function flushDirty(max = SYNC_FLUSH_LIMIT, budgetMs = Infinity): Promise<number> {
  const deadline = Date.now() + budgetMs;
  let done = 0;
  while (done < max && Date.now() < deadline) {
    const count = await db.transaction(async () => {
      const batch = await db
        .prepare('SELECT host FROM host_summary_dirty ORDER BY host LIMIT ? FOR UPDATE SKIP LOCKED')
        .all(Math.min(SQL_BATCH, max - done));
      if (!batch.length) return 0;
      const hosts = JSON.stringify(batch.map((row) => row.host));
      const rows = await db
        .prepare(
          `SELECT host, ${AGGREGATE_COLUMNS} FROM assets_visible WHERE host IN (SELECT value FROM json_each(?)) GROUP BY host`,
        )
        .all(hosts);
      await db
        .prepare('DELETE FROM host_summary WHERE host IN (SELECT value FROM json_each(?))')
        .run(hosts);
      const insert = db.prepare(
        'INSERT INTO host_summary(host,asset_count,risk_score,last_seen,first_seen,legacy_path_count,path_count,updated_at) VALUES(?,?,?,?,?,?,?,?)',
      );
      const now = new Date().toISOString();
      for (const row of rows)
        await insert.run(
          row.host,
          row.asset_count,
          row.risk_score,
          row.last_seen,
          row.first_seen,
          row.legacy_path_count,
          row.path_count,
          now,
        );
      await db
        .prepare('DELETE FROM host_summary_dirty WHERE host IN (SELECT value FROM json_each(?))')
        .run(hosts);
      return batch.length;
    });
    if (!count) break;
    done += count;
  }
  return done;
}

/** 分批把剩余脏 host 清完，每批之间让出事件循环。同一时刻只跑一个。 */
function flushInBackground(): void {
  if (backgroundRunning) return;
  backgroundRunning = true;
  const step = async () => {
    try {
      const done = await flushDirty(BACKGROUND_BATCH);
      if (done >= BACKGROUND_BATCH) {
        setImmediate(step);
        return;
      }
    } catch {
      /* 留给下次请求重试；脏标记还在表里，不会丢 */
    }
    backgroundRunning = false;
  };
  setImmediate(step);
}

/**
 * 读路径调用：尽量让汇总表变新。
 * 返回 true 表示 host_summary 已与 assets 一致、可以直接查；
 * 返回 false 表示脏数据太多，本次请求应回退到实时聚合（结果始终正确，只是慢）。
 */
export async function ensureHostSummaryFresh(): Promise<boolean> {
  // Read workers never write or rebuild on the request path. Dirty summaries
  // use the existing accurate live-aggregation fallback until maintenance finishes.
  if (databaseReadOnly) return (await dirtyCount()) === 0;
  let pending = await dirtyCount();
  if (pending === 0) return true;
  if (pending > SYNC_FLUSH_LIMIT) {
    flushInBackground();
    return false;
  }
  await flushDirty(pending, SYNC_BUDGET_MS);
  pending = await dirtyCount();
  if (pending === 0) return true;
  // 还有剩：要么同步重算期间又有新写入（推送正在进行），要么这批 host 太大吃掉了时间预算。
  // 两种情况都交给后台补齐，本次回退实时聚合。
  flushInBackground();
  return false;
}

/** 把库里所有 host 标记为脏。条件与 schema.sql 里三个触发器的 WHEN 保持一致。 */
async function markAllHostsDirty(): Promise<void> {
  // host > '' 让 SQLite 走 idx_assets_host 的范围扫描（顺带排除了 NULL 和空串），
  // trim(host) <> '' 再排掉纯空白 —— 两个条件合起来与触发器的判断完全等价。
  await db.exec(`INSERT OR IGNORE INTO host_summary_dirty(host)
             SELECT DISTINCT host FROM assets_visible WHERE host > '' AND trim(host) <> ''`);
}

/**
 * 从 assets 全量重建。用于一致性校准。返回汇总表最终的行数。
 *
 * 没有用「DELETE + INSERT..SELECT..GROUP BY host」一条语句做完：那要给整表的
 * COUNT(DISTINCT url) 建临时 B-树，53 万资产实测需要几百 MB 临时空间，而容器是
 * read_only + tmpfs /tmp 只有 64MB，直接报 SQLITE_FULL。改 temp_store=MEMORY 能跑通
 * （3.70s），但峰值 RSS 708MB —— 拿 OOM 风险换几秒，不划算。
 * 所以改成标脏 + 分批重算，走和日常增量同一条路，每批只聚合 SQL_BATCH 个 host。
 *
 * 这是同步的，53 万 host 约十几秒，只适合手动校准，不要放进请求路径。
 */
export async function rebuildHostSummary(): Promise<number> {
  await db.exec('DELETE FROM host_summary');
  await markAllHostsDirty();
  while ((await flushDirty(BACKGROUND_BATCH)) > 0) {
    /* 一批批算完 */
  }
  return await summaryCount();
}

/**
 * 启动时确保汇总表可用：空表但库里已有资产时，把所有 host 标脏（老库首次升级到这套机制）。
 *
 * 只标脏、不在启动路径上算 —— 几十万 host 要十几秒，不该拖住容器启动，更不该让
 * 启动去踩 rebuildHostSummary 那条同步长任务。第一批请求会走回退路径（结果正确，只是慢），
 * 后台补齐后自动切回汇总表。
 */
export async function initHostSummary(): Promise<void> {
  const hasAssets = await db
    .prepare("SELECT 1 FROM assets_visible WHERE host IS NOT NULL AND trim(host) <> '' LIMIT 1")
    .get();
  if (!hasAssets) return;
  if ((await summaryCount()) > 0) return;
  await markAllHostsDirty();
}
