import { db } from '../db';

type Query = {
  sort: 'risk' | 'last_seen' | 'host' | 'path_count';
  dir: 'asc' | 'desc';
  size: number;
  page: number;
  stats?: 'full' | 'defer';
};
/** risk_score, path_count and host are NOT NULL. Spell out their physical
 * index order so the PostgreSQL compatibility translator cannot change it.
 * last_seen can be NULL and keeps the existing display semantics. */
export function summaryOrderSql(query:Pick<Query,'sort'|'dir'>,alias=''):string {
  const prefix=alias?alias+'.':'';
  const dir=query.dir==='asc'?'ASC':'DESC';
  if(query.sort==='host')return `${prefix}host ${dir} NULLS ${dir==='ASC'?'LAST':'FIRST'}`;
  const col={risk:'risk_score',last_seen:'last_seen',path_count:'path_count'}[query.sort];
  const nulls=query.sort==='last_seen'?(dir==='ASC'?'FIRST':'LAST'):(dir==='ASC'?'LAST':'FIRST');
  return `${prefix}${col} ${dir} NULLS ${nulls},${prefix}host ASC NULLS LAST`;
}
/** Correct the small pending set in the SELECT snapshot. Readers never clear
 * flags or wait for the maintenance writer, and deleted hosts disappear. */
export async function correctedSummaryPage(query: Query): Promise<{ total: number; items: any[] }> {
  const needsUrls = query.stats !== 'defer' || query.sort === 'path_count';
  const path =
    query.sort === 'path_count'
      ? `COALESCE(NULLIF((
    SELECT COUNT(DISTINCT ap.path) FROM assets_visible ax JOIN asset_paths ap ON ap.asset_id=ax.id WHERE ax.host=d.host
  ),0),l.legacy_path_count)`
      : '0';
  return db
    .prepare(
      `WITH dirty AS MATERIALIZED (SELECT host FROM host_summary_dirty),
  live AS MATERIALIZED (
    SELECT d.host,l.risk_score,l.last_seen,l.legacy_path_count,${path} AS path_count
    FROM dirty d CROSS JOIN LATERAL (
      SELECT COUNT(*) AS asset_count,
        MAX(CASE risk WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END) AS risk_score,
        MAX(last_seen) AS last_seen,
        ${needsUrls?"COUNT(DISTINCT CASE WHEN url IS NOT NULL AND trim(url)<>'' THEN url END)":'0'} AS legacy_path_count
      FROM assets_visible a WHERE a.host=d.host AND trim(a.host)<>''
    ) l WHERE l.asset_count>0
  ),clean_page AS MATERIALIZED (
    SELECT s.host,s.risk_score,s.last_seen,s.legacy_path_count,s.path_count FROM host_summary s
    WHERE NOT EXISTS(SELECT 1 FROM dirty d WHERE d.host=s.host)
    ORDER BY ${summaryOrderSql(query,'s')} LIMIT ?
  ),candidates AS MATERIALIZED (
    SELECT * FROM clean_page
    UNION ALL SELECT * FROM live
  ),selected AS (
    SELECT host,risk_score,last_seen,legacy_path_count,
      row_number() OVER(ORDER BY ${summaryOrderSql(query)}) AS ord
    FROM candidates ORDER BY ${summaryOrderSql(query)} LIMIT ? OFFSET ?
  ) SELECT (SELECT COUNT(*) FROM host_summary)
    -(SELECT COUNT(*) FROM host_summary s JOIN dirty d ON d.host=s.host)
    +(SELECT COUNT(*) FROM live) AS total,
    COALESCE((SELECT jsonb_agg(row_to_json(selected) ORDER BY selected.ord) FROM selected),'[]'::jsonb) AS items`,
    )
    .get(query.page * query.size, query.size, (query.page - 1) * query.size);
}
