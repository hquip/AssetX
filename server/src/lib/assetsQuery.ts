import { buildWhere } from './search';

const RISK_ORDER =
  "CASE a.risk WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END";

export const ASSET_SORTABLE: Record<string, string> = {
  last_seen: 'a.last_seen',
  first_seen: 'a.first_seen',
  status_code: 'a.status_code',
  port: 'a.port',
  host: 'a.host',
  risk: RISK_ORDER,
};

/**
 * scope 由调用方从 vendorScopeFor(req) / vendorScopeSql(ids) 取得，必传。
 *
 * 设成必选参数而不是可选：服务端用 tsx 直跑、没有 tsc 类型检查，漏传不会在构建期暴露。
 * 这里主动抛错，让漏改的出口立刻 500 —— 失败方向必须是拒绝服务，而不是静默放行
 * 全部厂商的资产。
 *
 * scope 会一起进 whereSql/params，因此调用方基于两者做的缓存 key（library/assets 的
 * total 缓存）天然按可见范围分隔，不会把 A 用户的总数喂给 B 用户。
 */
export function assetFilters(qp: Record<string, any>, scope: { sql: string; params: number[] }) {
  if (!scope || typeof scope.sql !== 'string') {
    throw new Error('assetFilters: 缺少 SRC 可见范围，调用方必须传入 vendorScopeFor(req)');
  }
  const { where, params } = buildWhere(qp.q || '', 'a');
  const cond = [where, scope.sql];
  const p: any[] = [...params, ...scope.params];

  if (qp.source) {
    cond.push('EXISTS (SELECT 1 FROM asset_sources afs WHERE afs.asset_id=a.id AND afs.source=?)');
    p.push(String(qp.source).toLowerCase());
  }
  for (const [key, col] of [
    ['type', 'a.type'],
    ['risk', 'a.risk'],
  ] as const) {
    if (qp[key]) {
      cond.push(`${col}=?`);
      p.push(String(qp[key]).toLowerCase());
    }
  }
  if (qp.risks) {
    const list = String(qp.risks)
      .split(',')
      .map((x) => x.trim().toLowerCase())
      .filter(Boolean);
    if (list.length) {
      cond.push(`a.risk IN (${list.map(() => '?').join(',')})`);
      p.push(...list);
    }
  }
  if (qp.vendor_id) {
    cond.push('a.vendor_id=?');
    p.push(Number(qp.vendor_id));
  }
  if (qp.scope_id) {
    cond.push('a.scope_id=?');
    p.push(Number(qp.scope_id));
  }
  if (qp.task_id) {
    cond.push('a.task_id=?');
    p.push(Number(qp.task_id));
  }
  if (qp.status) {
    cond.push('a.status_code=?');
    p.push(Number(qp.status));
  }
  return { whereSql: cond.join(' AND '), params: p };
}
