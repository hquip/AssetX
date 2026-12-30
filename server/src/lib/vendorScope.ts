// SRC（厂商）可见范围。试用账号只能看到自己挑选的若干个厂商，挑选与替换次数
// 由管理员通过 users.src_quota / src_swap_limit 控制。
//
// 判定一律基于 req.user（requireAuth 与 requireAiToken 都会填充它），所以 Web 会话
// 和 AI Token 走同一套规则 —— 否则用户拿 xai_ token 一调就绕过去了。
import type { FastifyRequest } from 'fastify';
import { db } from '../db';

/** -1 表示不限；管理员与正式会员同样不受限。 */
export const SRC_UNLIMITED = -1;

export interface SrcQuotaState {
  quota: number;
  swap_limit: number;
  swap_used: number;
  swap_left: number;
  unlimited: boolean;
  vendor_ids: number[];
  vendors: Array<{ id: number; name: string }>;
}

function principal(req: FastifyRequest): any {
  return (req as any).user;
}

/** 该用户是否完全不受 SRC 限制。 */
export function isSrcUnlimited(user: any): boolean {
  if (!user) return false;
  if (user.role === 'admin' || user.role === 'operator') return true;
  if (user.plan === 'member') return true;
  return Number(user.src_quota) === SRC_UNLIMITED;
}

/** 按挑选先后返回，先挑的排前面 —— 额度收紧时留下的就是这一头。 */
export async function pickedVendorIds(userId: number): Promise<number[]> {
  return (
    (await db
      .prepare('SELECT vendor_id FROM user_vendors WHERE user_id=? ORDER BY picked_at,vendor_id')
      .all(userId)) as Array<{ vendor_id: number }>
  ).map((row) => row.vendor_id);
}

/**
 * 当前请求可见的厂商 ID。
 * null = 不限；数组 = 仅这些厂商（空数组表示一个都看不到）。
 */
export async function allowedVendorIds(req: FastifyRequest): Promise<number[] | null> {
  const user = principal(req);
  if (!user) return []; // 没有用户上下文时保守全挡，不应发生
  if (isSrcUnlimited(user)) return null;
  const ids = await pickedVendorIds(Number(user.uid));
  // 兜底截断。正常路径上 user_vendors 的行数不会超过额度（挑选时校验、管理员改额度时
  // trimPickedVendors 会裁），但这里是所有数据出口的唯一闸门：万一哪条写入路径漏了，
  // 宁可少给也不能多给。
  const quota = Number(user.src_quota);
  return quota >= 0 && ids.length > quota ? ids.slice(0, quota) : ids;
}

/**
 * 拼可直接塞进 WHERE 的片段。alias 是 assets 表的别名。
 * 受限用户看不到 vendor_id IS NULL 的资产 —— 它不属于任何 SRC，放行等于开后门。
 */
export function vendorScopeSql(
  ids: number[] | null,
  alias = 'a',
): { sql: string; params: number[] } {
  if (ids === null) return { sql: '1=1', params: [] };
  if (!ids.length) return { sql: '0=1', params: [] };
  // alias 传空字符串表示查询里只有一张表、列名不带前缀。
  const col = alias ? `${alias.replace(/\.$/, '')}.vendor_id` : 'vendor_id';
  return {
    sql: `${col} IN (${ids.map(() => '?').join(',')})`,
    params: ids,
  };
}

/** allowedVendorIds + vendorScopeSql 的快捷方式。 */
export async function vendorScopeFor(
  req: FastifyRequest,
  alias = 'a',
): Promise<{ sql: string; params: number[] }> {
  return vendorScopeSql(await allowedVendorIds(req), alias);
}

/**
 * 情报表（asset_paths / asset_javascript / asset_changes 等）没有 vendor_id，
 * 只能顺着 asset_id 回到 assets。
 *
 * 必须写成 IN (SELECT ...)，不要写 EXISTS：EXISTS 是相关子查询，规划器会全扫情报表
 * 再逐行回查主键，生产实测 asset_paths 取 50 条 5272ms、COUNT 41425ms —— 单连接下
 * 足够把整站焊死。IN (SELECT ...) 让 SQLite 先用 idx_assets_vendor 物化 id 列表并建
 * Bloom filter，同样两个厂商 COUNT 380ms、取 50 条 122ms，且结果完全一致。
 *
 * 选 IN 而非 JOIN（383ms，同档）是因为它只往 WHERE 里加一个条件，不改查询结构，
 * 不会给外层已有的 GROUP BY / DISTINCT 引入重复行。
 */
export function vendorScopeSub(
  ids: number[] | null,
  assetIdExpr: string,
): { sql: string; params: number[] } {
  if (ids === null) return { sql: '1=1', params: [] };
  if (!ids.length) return { sql: '0=1', params: [] };
  return {
    sql: `${assetIdExpr} IN (SELECT sa.id FROM assets sa
      WHERE sa.vendor_id IN (${ids.map(() => '?').join(',')}))`,
    params: ids,
  };
}

/** 单条资产的归属校验，用于 /assets/:id 这类按主键取数的端点。 */
export function canSeeVendor(ids: number[] | null, vendorId: unknown): boolean {
  if (ids === null) return true;
  if (vendorId === null || vendorId === undefined) return false;
  return ids.includes(Number(vendorId));
}

/**
 * 给前端/管理端用的完整状态。
 *
 * user 既可能是 requireAuth 填的 req.user（主键在 uid），也可能是直接从 users 表
 * SELECT 出来的行（主键在 id），两边都接。
 */
export async function srcQuotaState(user: any): Promise<SrcQuotaState> {
  const unlimited = isSrcUnlimited(user);
  const userId = Number(user?.uid ?? user?.id);
  const quota = Number(user?.src_quota ?? SRC_UNLIMITED);
  const all = await pickedVendorIds(userId);
  // 与 allowedVendorIds 同口径：界面显示的「我的 SRC」必须等于实际能看到的那几个。
  const ids = !unlimited && quota >= 0 && all.length > quota ? all.slice(0, quota) : all;
  const swapLimit = Number(user?.src_swap_limit ?? 0);
  const swapUsed = Number(user?.src_swap_used ?? 0);
  // 已挑的厂商在「全开」之后仍然留在表里：万一管理员把额度收回去，之前的选择还在，
  // 不用让人重选一遍。这里照样把名字带出来，前端要显示「我的 SRC」。
  const vendors = ids.length
    ? ((await db
        .prepare(
          `SELECT id,name FROM vendors WHERE id IN (${ids.map(() => '?').join(',')})
        ORDER BY name`,
        )
        .all(...ids)) as Array<{ id: number; name: string }>)
    : [];
  return {
    quota,
    swap_limit: swapLimit,
    swap_used: swapUsed,
    swap_left: Math.max(0, swapLimit - swapUsed),
    unlimited,
    vendor_ids: ids,
    vendors,
  };
}
