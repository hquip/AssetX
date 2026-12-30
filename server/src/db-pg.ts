import { AsyncLocalStorage } from 'node:async_hooks';
import { isMainThread, workerData } from 'node:worker_threads';
import pg from 'pg';
import { translateSql } from './lib/pgSql';
import { setTimeout as delay } from 'node:timers/promises';
import { isTransientDatabaseError } from './lib/databaseErrors';
pg.types.setTypeParser(20, (value) => {
  const number = Number(value);
  if (!Number.isSafeInteger(number))
    throw new Error('Database integer exceeds the safe JavaScript range');
  return number;
});
export type Row = Record<string, any>;
export const databaseReadOnly = !isMainThread && workerData?.assetxDatabaseWorker === 'library';
const identityTables = new Set([
  'users',
  'invite_codes',
  'audit_logs',
  'ingest_tokens',
  'ai_api_tokens',
  'vendors',
  'scopes',
  'tasks',
  'assets',
  'asset_sources',
  'asset_observations',
  'asset_paths',
  'external_urls',
  'asset_javascript',
  'asset_javascript_versions',
  'asset_facts',
  'asset_changes',
  'hae_rule_sets',
  'hae_rules',
  'hae_rule_matches',
  'feedback',
  'feedback_replies',
]);
class Statement {
  constructor(
    private database: PgDatabase,
    private sql: string,
  ) {}
  async get(...params: any[]): Promise<any> {
    return (await this.database.query(this.sql, params)).rows[0];
  }
  async all(...params: any[]): Promise<any[]> {
    return (await this.database.query(this.sql, params)).rows;
  }
  async run(...params: any[]): Promise<{ changes: number; lastInsertRowid: number }> {
    let sql = translateSql(this.sql);
    const table = /^\s*INSERT\s+INTO\s+(\w+)/i.exec(sql)?.[1];
    if (table && identityTables.has(table) && !/\bRETURNING\b/i.test(sql))
      sql = sql.replace(/;\s*$/, '') + ' RETURNING id';
    const result = await this.database.queryNative(sql, params);
    return { changes: result.rowCount || 0, lastInsertRowid: result.rows[0]?.id ?? 0 };
  }
}
export class PgDatabase {
  private pool = new pg.Pool({
    host: process.env.PGHOST || 'assetx-postgres',
    port: Number(process.env.PGPORT || 5432),
    user: process.env.PGUSER || 'assetx',
    database: process.env.PGDATABASE || 'assetx',
    password: process.env.PGPASSWORD || process.env.POSTGRES_PASSWORD,
    max: Number(process.env.PG_POOL_MAX || (isMainThread ? 8 : workerData?.purpose==='ai-assets'?5:3)),
    connectionTimeoutMillis: 10000,
    idleTimeoutMillis: 30000,
    application_name: isMainThread
      ? 'assetx-api'
      : `assetx-${workerData?.assetxDatabaseWorker || 'worker'}`,
    options: '-c statement_timeout=60000 -c idle_in_transaction_session_timeout=60000 -c max_parallel_workers_per_gather=0',
  });
  private context = new AsyncLocalStorage<pg.PoolClient>();
  private subscriptions = new Set<() => void>();
  private savepoint = 0;
  constructor() {
    // A checked-out client is outside the pool's idle error handler.
    this.pool.on('connect', (client) => {
      client.on('error', (error) => {
        console.error('PostgreSQL connection error', { code: (error as any).code });
      });
    });
    this.pool.on('error', (error) =>
      console.error('PostgreSQL idle connection error', { code: (error as any).code }),
    );
  }
  prepare(sql: string): Statement {
    return new Statement(this, sql);
  }
  async connectAsync(): Promise<void> {
    for (let attempt = 0; ; attempt++) {
      try {
        await this.pool.query('SELECT 1');
        return;
      } catch (error) {
        if (attempt >= 4 || !isTransientDatabaseError(error)) throw error;
        await delay(1000 * 2 ** attempt);
      }
    }
  }
  async subscribeChanges(callback: (channel?: string) => void): Promise<() => void> {
    let stopped = false;
    let connecting = false;
    let active: pg.PoolClient | undefined;
    let timer: ReturnType<typeof setTimeout> | undefined;
    let retryDelay = 1000;
    const notify = (channel?: string) => {
      try {
        callback(channel);
      } catch (error) {
        console.error('PostgreSQL notification callback failed', { message: (error as Error).message });
      }
    };
    const scheduleReconnect = () => {
      if (stopped || timer) return;
      timer = setTimeout(() => {
        timer = undefined;
        void connect();
      }, retryDelay);
      retryDelay = Math.min(30_000, retryDelay * 2);
    };
    const stop = () => {
      if (stopped) return;
      stopped = true;
      if (timer) clearTimeout(timer);
      if (active) {
        const client = active;
        active = undefined;
        client.release(true);
      }
      this.subscriptions.delete(stop);
    };
    const connect = async () => {
      if (stopped || connecting || active) return;
      connecting = true;
      let client: pg.PoolClient | undefined;
      try {
        client = await this.pool.connect();
        if (stopped) {
          client.release(true);
          return;
        }
        active = client;
        const release = () => {
          if (active !== client) return;
          active = undefined;
          client!.release(true);
          notify();
          if (!connecting) scheduleReconnect();
        };
        client.on('notification', (notification) => notify(notification.channel));
        client.once('error', release);
        client.once('end', release);
        await client.query('LISTEN assetx_changed');
        await client.query('LISTEN assetx_overview_published');
        await client.query('LISTEN assetx_quality_rollup_changed');
        if (active === client && !stopped) {
          retryDelay = 1000;
          notify();
        }
      } catch {
        if (client && active === client) {
          active = undefined;
          client.release(true);
        }
      } finally {
        connecting = false;
        if (!active && !stopped) scheduleReconnect();
      }
    };
    this.subscriptions.add(stop);
    await connect();
    return stop;
  }
  async query(sql: string, params: any[] = []): Promise<pg.QueryResult<any>> {
    return this.queryNative(translateSql(sql), params);
  }
  async queryNative(sql: string, params: any[] = []): Promise<pg.QueryResult<any>> {
    return (this.context.getStore() || this.pool).query(sql, params);
  }
  async exec(sql: string): Promise<void> {
    if (/^\s*(BEGIN|COMMIT|ROLLBACK)\b/i.test(sql))
      throw new Error('Use db.transaction() for transaction isolation');
    const pragma = /^\s*PRAGMA\s+user_version\s*=\s*(\d+)/i.exec(sql);
    if (pragma) {
      await this.pool.query(
        "INSERT INTO assetx_meta(key,value) VALUES('user_version',$1) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
        [pragma[1]],
      );
      return;
    }
    await this.query(sql);
  }
  async transaction<T>(work: () => T | Promise<T>): Promise<T> {
    const existing = this.context.getStore();
    if (existing) {
      const name = `nested_${++this.savepoint}`;
      await existing.query(`SAVEPOINT ${name}`);
      try {
        const result = await work();
        await existing.query(`RELEASE SAVEPOINT ${name}`);
        return result;
      } catch (error) {
        await existing.query(`ROLLBACK TO SAVEPOINT ${name}`);
        await existing.query(`RELEASE SAVEPOINT ${name}`);
        throw error;
      }
    }
    const client = await this.pool.connect();
    try {
      await client.query('BEGIN');
      const result = await this.context.run(client, async () => await work());
      await client.query('COMMIT');
      return result;
    } catch (error) {
      try {
        await client.query('ROLLBACK');
      } catch {}
      throw error;
    } finally {
      client.release();
    }
  }
  async close(): Promise<void> {
    for (const stop of this.subscriptions) stop();
    await this.pool.end();
  }
}
export const db = new PgDatabase();
