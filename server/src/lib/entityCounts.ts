// vendors / scopes 列表里的资产计数缓存。
//
// 这两个列表原本给每一行各跑一次相关子查询(`SELECT COUNT(*) FROM assets_visible WHERE vendor_id=v.id`)，
// 而前端不传分页参数、走的是全量分支：108 个 vendor 各 2 次、651 个 scope 各 1 次，
// 实测 39ms / 26ms。改写成一次 GROUP BY 并不会更快 —— 两种写法扫描的索引条目总数相同，
// 都是「assets 的全部行」，只是少了几百次语句执行开销。
//
// 真正的解法是别每次请求都数。计数不需要强实时，用与 routes/stats.ts 相同的
// stale-while-revalidate 缓存：冷启动算一次，之后直接读内存；过期后先返回旧值、
// 把重算放到响应之后，用户不等待。界面上的增删改会主动 invalidate()，所以人工操作是即时可见的，
// 只有推送带来的变化最多陈旧 TTL_MS。

import { db } from '../db';

const TTL_MS = 30_000;

export interface EntityCounts {
  /** vendor_id → 该单位下的资产数 */
  vendorAssets: Map<number, number>;
  /** vendor_id → 该单位下的根域名数 */
  vendorScopes: Map<number, number>;
  /** scope_id → 该根域名下的资产数 */
  scopeAssets: Map<number, number>;
}

let cache: { at: number; data: EntityCounts } | null = null;
let refreshing = false;

function toMap(rows: Array<{ k: number | null; c: number }>): Map<number, number> {
  const map = new Map<number, number>();
  for (const row of rows) if (row.k !== null) map.set(row.k, row.c);
  return map;
}

async function compute(): Promise<EntityCounts> {
  const all = async (sql: string) =>
    (await db.prepare(sql).all()) as Array<{ k: number | null; c: number }>;
  return {
    vendorAssets: toMap(
      await all(
        'SELECT vendor_id k, COUNT(*) c FROM assets_visible WHERE vendor_id IS NOT NULL GROUP BY vendor_id',
      ),
    ),
    vendorScopes: toMap(
      await all(
        'SELECT vendor_id k, COUNT(*) c FROM scopes WHERE vendor_id IS NOT NULL GROUP BY vendor_id',
      ),
    ),
    scopeAssets: toMap(
      await all(
        'SELECT scope_id k, COUNT(*) c FROM assets_visible WHERE scope_id IS NOT NULL GROUP BY scope_id',
      ),
    ),
  };
}

export async function entityCounts(): Promise<EntityCounts> {
  const now = Date.now();
  if (!cache) {
    cache = { at: now, data: await compute() };
    return cache.data;
  }
  if (now - cache.at >= TTL_MS && !refreshing) {
    refreshing = true;
    setImmediate(async () => {
      try {
        cache = { at: Date.now(), data: await compute() };
      } catch {
        /* 重算失败则保留旧缓存，下次请求再试 */
      } finally {
        refreshing = false;
      }
    });
  }
  return cache.data;
}

/** 界面上增删改 vendor/scope/资产后调用，让下次请求立即重算。 */
export function invalidateEntityCounts(): void {
  cache = null;
}
