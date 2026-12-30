import { db } from '../db';

// A repeated conflict key starts another statement, preserving sequential
// metadata and seen_count updates without PostgreSQL's duplicate-row error.
export async function executeIntelligenceRows(sql: string, rows: unknown[][], identity: (row: unknown[]) => string): Promise<void> {
  if (!rows.length) return;
  const values = /\bVALUES\s*\(([^)]*)\)/i.exec(sql);
  if (!values) throw new Error('bulk intelligence requires one VALUES tuple');
  const tuple = `(${values[1]})`;
  let batch: unknown[][] = [];
  let keys = new Set<string>();
  const flush = async () => {
    if (!batch.length) return;
    const statement = sql.slice(0, values.index) + 'VALUES ' + batch.map(() => tuple).join(',') + sql.slice(values.index + values[0].length);
    await db.prepare(statement).run(...batch.flat());
    batch = [];
    keys = new Set();
  };
  for (const row of rows) {
    const key = identity(row);
    if (batch.length >= 256 || keys.has(key)) await flush();
    batch.push(row);
    keys.add(key);
  }
  await flush();
}
