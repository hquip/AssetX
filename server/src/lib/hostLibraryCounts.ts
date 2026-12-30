import { db } from '../db';

export type HostLibraryCounts = { external_count: number; javascript_count: number };

export async function storedLibraryCounts(
  hosts: string[],
): Promise<Map<string, HostLibraryCounts>> {
  const out = new Map<string, HostLibraryCounts>();
  if (
    !hosts.length ||
    !(await db.prepare("SELECT 1 FROM host_library_state WHERE key='ready_v1'").get())
  )
    return out;
  const rows = (await db
    .prepare(
      `SELECT p.value AS host,c.external_count,c.javascript_count
    FROM json_each(?) p LEFT JOIN host_library_counts c ON c.host=p.value
    WHERE NOT EXISTS (SELECT 1 FROM host_library_dirty d WHERE d.host=p.value)`,
    )
    .all(JSON.stringify(hosts))) as Array<{
    host: string;
    external_count: number | null;
    javascript_count: number | null;
  }>;
  for (const row of rows)
    out.set(row.host, {
      external_count: Number(row.external_count ?? 0),
      javascript_count: Number(row.javascript_count ?? 0),
    });
  return out;
}

/** Build once in a maintenance process; triggers preserve changes committed
 * during the consistent read snapshot. Readers use live counts until ready. */
export async function initializeLibraryCounts(): Promise<void> {
  if (await db.prepare("SELECT 1 FROM host_library_state WHERE key='ready_v1'").get()) return;
  const counts = new Map<string, HostLibraryCounts>();
  await db.transaction(async () => {
    const external = (await db
      .prepare(
        `SELECT a.host,COUNT(DISTINCT e.url) c
      FROM assets_visible a INDEXED BY idx_assets_host CROSS JOIN external_urls e ON e.asset_id=a.id
      WHERE a.host>'' AND trim(a.host)<>'' GROUP BY a.host`,
      )
      .all()) as Array<{ host: string; c: number }>;
    for (const row of external)
      counts.set(row.host, { external_count: Number(row.c), javascript_count: 0 });
    const javascript = (await db
      .prepare(
        `SELECT a.host,COUNT(DISTINCT j.url) c
      FROM assets_visible a INDEXED BY idx_assets_host CROSS JOIN asset_javascript j ON j.asset_id=a.id
      WHERE a.host>'' AND trim(a.host)<>'' AND j.is_key=1 GROUP BY a.host`,
      )
      .all()) as Array<{ host: string; c: number }>;
    for (const row of javascript) {
      const value = counts.get(row.host) ?? { external_count: 0, javascript_count: 0 };
      value.javascript_count = Number(row.c);
      counts.set(row.host, value);
    }
  });
  // Incomplete earlier attempts have no ready marker and cannot be read. Remove
  // stale rows before reseeding; never clear dirty flags raised by current writes.
  const oldHosts = (await db.prepare('SELECT host FROM host_library_counts').all()) as Array<{
    host: string;
  }>;
  for (let offset = 0; offset < oldHosts.length; offset += 500) {
    await db
      .prepare('DELETE FROM host_library_counts WHERE host IN (SELECT value FROM json_each(?))')
      .run(JSON.stringify(oldHosts.slice(offset, offset + 500).map((row) => row.host)));
    await new Promise<void>((resolve) => setImmediate(resolve));
  }
  const values = [...counts].map(([host, value]) => ({ host, ...value }));
  const insert =
    db.prepare(`INSERT INTO host_library_counts(host,external_count,javascript_count,updated_at)
    SELECT json_extract(value,'$.host'),json_extract(value,'$.external_count')::integer,
      json_extract(value,'$.javascript_count')::integer,? FROM json_each(?)`);
  const now = new Date().toISOString();
  for (let offset = 0; offset < values.length; offset += 500) {
    await insert.run(now, JSON.stringify(values.slice(offset, offset + 500)));
    await new Promise<void>((resolve) => setImmediate(resolve));
  }
  await db
    .prepare("INSERT OR IGNORE INTO host_library_state(key,value) VALUES('ready_v1',?)")
    .run(now);
}

/** Aggregate before taking a writer lock, then publish and clear flags in the
 * same transaction. A concurrent commit rejects the upgrade and retains flags. */
export async function refreshLibraryCounts(max = 25): Promise<number> {
  return await db.transaction(async () => {
    const hosts = (
      (await db
        .prepare('SELECT host FROM host_library_dirty ORDER BY host LIMIT ? FOR UPDATE SKIP LOCKED')
        .all(max)) as Array<{ host: string }>
    ).map((row) => row.host);
    if (!hosts.length) {
      return 0;
    }
    const rows = (await db
      .prepare(
        `SELECT h.value AS host,
      (SELECT COUNT(DISTINCT e.url) FROM assets_visible a JOIN external_urls e ON e.asset_id=a.id WHERE a.host=h.value) external_count,
      (SELECT COUNT(DISTINCT j.url) FROM assets_visible a JOIN asset_javascript j ON j.asset_id=a.id
        WHERE a.host=h.value AND j.is_key=1) javascript_count
      FROM json_each(?) h`,
      )
      .all(JSON.stringify(hosts))) as Array<{
      host: string;
      external_count: number;
      javascript_count: number;
    }>;
    const save =
      db.prepare(`INSERT INTO host_library_counts(host,external_count,javascript_count,updated_at)
      VALUES(?,?,?,?) ON CONFLICT(host) DO UPDATE SET external_count=excluded.external_count,
        javascript_count=excluded.javascript_count,updated_at=excluded.updated_at`);
    const drop = db.prepare('DELETE FROM host_library_counts WHERE host=?');
    const now = new Date().toISOString();
    for (const row of rows) {
      if (!row.external_count && !row.javascript_count) await drop.run(row.host);
      else await save.run(row.host, row.external_count, row.javascript_count, now);
    }
    await db
      .prepare('DELETE FROM host_library_dirty WHERE host IN (SELECT value FROM json_each(?))')
      .run(JSON.stringify(hosts));
    return hosts.length;
  });
}
