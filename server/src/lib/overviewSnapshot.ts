import { db } from '../db';

export type OverviewAggregates = {
  total: number;
  risk: Array<{ risk: string; c: number }>;
  byType: Array<{ type: string; c: number }>;
  sources: Array<{ source: string; c: number }>;
  trend: Array<{ d: string; c: number }>;
  vendors: Record<
    string,
    { total: number; risk: Record<string, number>; types: Record<string, number> }
  >;
};

const GROUPS_SQL = `SELECT kind,vendor_id,label,c FROM assetx_quality_rollup WHERE c>0`;

/** Statement-level PostgreSQL triggers maintain small dimension counters.
 * Publishing a consistent snapshot never scans the asset/evidence tables. */
export async function refreshOverviewSnapshot(): Promise<boolean> {
  return db.transaction(async () => {
    await db.exec('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ');
    if (!(await db.prepare('SELECT pg_try_advisory_xact_lock(174788,1) locked').get()).locked)
      return false;
    const rows = await db.prepare(GROUPS_SQL).all();
    const data: OverviewAggregates = {
      total: 0,
      risk: [],
      byType: [],
      sources: [],
      trend: [],
      vendors: {},
    };
    for (const row of rows) {
      const n = Number(row.c);
      if (row.kind === 'total') data.total = n;
      else if (row.kind === 'risk') data.risk.push({ risk: row.label, c: n });
      else if (row.kind === 'type') data.byType.push({ type: row.label, c: n });
      else if (row.kind === 'day') data.trend.push({ d: row.label, c: n });
      else if (row.kind === 'source') data.sources.push({source:row.label,c:n});
      else if (['vendor','vendor_risk','vendor_type'].includes(row.kind)) {
        const vendor = (data.vendors[String(row.vendor_id)] ||= { total: 0, risk: {}, types: {} });
        if (row.kind === 'vendor') vendor.total = n;
        if (row.kind === 'vendor_risk') vendor.risk[row.label] = n;
        if (row.kind === 'vendor_type') vendor.types[row.label] = n;
      }
    }
    data.risk.sort((a,b)=>a.risk.localeCompare(b.risk));
    data.byType.sort((a, b) => b.c - a.c || a.type.localeCompare(b.type));
    data.trend = data.trend
      .sort((a, b) => b.d.localeCompare(a.d))
      .slice(0, 14)
      .reverse();
    data.sources.sort((a,b)=>b.c-a.c||a.source.localeCompare(b.source));
    data.sources=data.sources.slice(0,20);
    await db
      .prepare(
        `INSERT INTO assetx_overview_snapshot(key,data,generated_at) VALUES('assets',?::jsonb,CURRENT_TIMESTAMP)
      ON CONFLICT(key) DO UPDATE SET data=excluded.data,generated_at=excluded.generated_at`,
      )
      .run(JSON.stringify(data));
    await db.prepare("SELECT pg_notify('assetx_overview_published','')").get();
    return true;
  });
}

export async function overviewAggregates(): Promise<OverviewAggregates> {
  let row = await db.prepare("SELECT data FROM assetx_overview_snapshot WHERE key='assets'").get();
  if (!row) {
    await refreshOverviewSnapshot();
    row = await db.prepare("SELECT data FROM assetx_overview_snapshot WHERE key='assets'").get();
  }
  if (!row) throw new Error('Overview snapshot is initializing');
  return row.data as OverviewAggregates;
}

export function scopedAggregates(data: OverviewAggregates, ids: number[]) {
  let total = 0;
  const risk: Record<string, number> = {},
    types: Record<string, number> = {};
  for (const id of new Set(ids)) {
    const vendor = data.vendors[String(id)];
    if (!vendor) continue;
    total += vendor.total;
    for (const [key, n] of Object.entries(vendor.risk)) risk[key] = (risk[key] || 0) + n;
    for (const [key, n] of Object.entries(vendor.types)) types[key] = (types[key] || 0) + n;
  }
  return {
    total,
    riskMap: risk,
    risk: Object.entries(risk).map(([risk, c]) => ({ risk, c })),
    byType: Object.entries(types)
      .map(([type, c]) => ({ type, c }))
      .sort((a, b) => b.c - a.c || a.type.localeCompare(b.type)),
  };
}
