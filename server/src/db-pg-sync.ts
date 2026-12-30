// Transitional PostgreSQL driver.
//
// The application currently exposes a synchronous DatabaseSync-shaped API in
// hundreds of call sites. This adapter keeps that surface while PostgreSQL
// calls run through libuv in a dedicated client; the route layer can then be
// converted to true async queries incrementally without another data move.
import deasync from 'deasync';
import pg from 'pg';

const { Client } = pg;
// SQLite exposed INTEGER primary keys as JS numbers. PostgreSQL returns BIGINT
// as strings by default; AssetX JWT and route schemas expect numeric IDs.
pg.types.setTypeParser(20, (value) => Number(value));
export type Row = Record<string, unknown>;
export const databaseReadOnly = false;

function wait<T>(promise: Promise<T>): T {
  let done = false;
  let value: T;
  let failure: unknown;
  promise.then((result) => { value = result; done = true; }, (error) => { failure = error; done = true; });
  deasync.loopWhile(() => !done);
  if (failure) throw failure;
  return value!;
}

function waitCallback<T>(register: (callback: (error: Error | null, value?: T) => void) => void): T {
  let done = false;
  let value: T | undefined;
  let failure: Error | null = null;
  register((error, result) => { failure = error; value = result; done = true; });
  deasync.loopWhile(() => !done);
  if (failure) throw failure;
  return value as T;
}

function replaceQuestionMarks(input: string): { sql: string; count: number } {
  let sql = '';
  let count = 0;
  let quoted = false;
  for (let i = 0; i < input.length; i += 1) {
    const char = input[i];
    if (char === "'") {
      sql += char;
      if (quoted && input[i + 1] === "'") sql += input[++i];
      else quoted = !quoted;
      continue;
    }
    if (!quoted && char === '?') sql += `$${++count}`;
    else sql += char;
  }
  return { sql, count };
}

function normalizeSql(source: string): string {
  let sql = source
    .replace(/\bBEGIN\s+IMMEDIATE\b/gi, 'BEGIN')
    .replace(/\s+INDEXED\s+BY\s+[A-Za-z_][A-Za-z0-9_]*/gi, '')
    .replace(/\bCOLLATE\s+NOCASE\b/gi, '')
    .replace(/\bdatetime\('now'\)/gi, 'CURRENT_TIMESTAMP::text')
    .replace(/\bdatetime\(([^)]+)\)/gi, 'CAST($1 AS timestamptz)')
    .replace(/\bjulianday\('now'\)/gi, 'EXTRACT(EPOCH FROM CURRENT_TIMESTAMP)')
    .replace(/\bjulianday\(([^)]+)\)/gi, 'EXTRACT(EPOCH FROM (CAST($1 AS timestamptz)))')
    .replace(/\bjson_each\(\?\)/gi, 'jsonb_array_elements_text(?::jsonb)')
    .replace(/\bjson_extract\(([^,]+),\s*'\$\.([A-Za-z_][A-Za-z0-9_]*)'\)/gi, "($1::jsonb ->> '$2')")
    .replace(/\bjson_valid\(([^)]+)\)/gi, '($1 IS NOT NULL)')
    .replace(/\binstr\(/gi, 'strpos(')
    .replace(/\bPRAGMA\s+data_version\b/gi, 'SELECT txid_current() AS data_version')
    .replace(/\bPRAGMA\s+user_version\b/gi, 'SELECT 0 AS user_version');
  sql = sql.replace(/\bINSERT\s+OR\s+IGNORE\s+INTO/gi, 'INSERT INTO');
  sql = sql.replace(/\bIS\s+\?/gi, 'IS NOT DISTINCT FROM ?');
  sql = sql.replace(/\bIS\s+NOT\s+\?/gi, 'IS DISTINCT FROM ?');
  const converted = replaceQuestionMarks(sql);
  return converted.sql;
}

function addConflictIgnore(sql: string): string {
  if (!/^\s*INSERT\s+INTO\b/i.test(sql) || /\bON\s+CONFLICT\b/i.test(sql)) return sql;
  const semicolon = sql.trimEnd().endsWith(';') ? ';' : '';
  const body = semicolon ? sql.trimEnd().slice(0, -1) : sql;
  return `${body} ON CONFLICT DO NOTHING${semicolon}`;
}

function addReturningId(sql: string): string {
  if (!/^\s*INSERT\s+INTO\b/i.test(sql) || /\bRETURNING\b/i.test(sql)) return sql;
  const semicolon = sql.trimEnd().endsWith(';') ? ';' : '';
  const body = semicolon ? sql.trimEnd().slice(0, -1) : sql;
  return `${body} RETURNING id${semicolon}`;
}

class PgStatement {
  constructor(private readonly database: PgDatabase, private readonly sourceSql: string) {}

  get(...values: unknown[]): Row | undefined {
    return this.database.query(this.sourceSql, values).rows[0] as Row | undefined;
  }

  all(...values: unknown[]): Row[] {
    return this.database.query(this.sourceSql, values).rows as Row[];
  }

  run(...values: unknown[]): { changes: number; lastInsertRowid?: number } {
    const sql = addReturningId(addConflictIgnore(normalizeSql(this.sourceSql)));
    const result = this.database.queryNormalized(sql, values);
    const first = result.rows[0] as { id?: number } | undefined;
    return { changes: result.rowCount ?? 0, lastInsertRowid: first?.id };
  }
}

class PgDatabase {
  private connected = false;
  private readonly client = new Client({
    host: process.env.PGHOST || 'assetx-postgres',
    port: Number(process.env.PGPORT || 5432),
    user: process.env.PGUSER || 'assetx',
    database: process.env.PGDATABASE || 'assetx',
    password: process.env.PGPASSWORD || process.env.POSTGRES_PASSWORD,
  });

  constructor() {
    // Do not connect while tsx is still evaluating the module graph. A
    // synchronous wait inside the loader can prevent its own promise hooks
    // from running; the first database call happens after bootstrapping.
  }

  private ensureConnected(): void {
    if (this.connected) return;
    wait(this.client.connect());
    this.connected = true;
    console.error('[assetx-pg] PostgreSQL connected');
  }

  async connectAsync(): Promise<void> {
    if (this.connected) return;
    await this.client.connect();
    this.connected = true;
    console.error('[assetx-pg] PostgreSQL connected');
  }

  prepare(sql: string): PgStatement { return new PgStatement(this, sql); }

  exec(sql: string): void {
    const normalized = normalizeSql(sql);
    if (/^\s*PRAGMA\b/i.test(normalized)) return;
    this.ensureConnected();
    waitCallback((callback) => this.client.query(addConflictIgnore(normalized), callback));
  }

  query(sql: string, values: unknown[] = []): pg.QueryResult<Row> {
    return this.queryNormalized(normalizeSql(sql), values);
  }

  queryNormalized(sql: string, values: unknown[] = []): pg.QueryResult<Row> {
    this.ensureConnected();
    try {
      return waitCallback((callback) => this.client.query(sql, values, callback)) as pg.QueryResult<Row>;
    } catch (error) {
      console.error('[assetx-pg] query failed', sql, values, error);
      throw error;
    }
  }

  close(): void {
    if (this.connected) wait(this.client.end());
  }
}

export const db = new PgDatabase();
