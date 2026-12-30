import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import {
  HttpResponseError,
  RetryableRequestError,
  emptyWatermark,
  fetchCheckpointBatch,
  loadWatermark,
  main,
  parseCli,
  postIngest,
  saveWatermark,
  type CliOptions,
  type SyncIdentity,
  withRetry,
} from './index.js';

function temporaryDirectory(): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'ghost-sync-test-'));
}

function identity(database = 'C:\\ghost\\sessions.db'): SyncIdentity {
  return {
    database,
    api: 'http://127.0.0.1:3000',
    source: 'ghost-test',
    includeRaw: false,
  };
}

test('CLI validates numeric limits and timeout', () => {
  assert.equal(parseCli(['--batch', '1']).batch, 1);
  assert.equal(parseCli(['--timeout', '1.5']).timeout, 1.5);
  assert.throws(() => parseCli(['--batch', '0']), /--batch/);
  assert.throws(() => parseCli(['--limit', '-1']), /--limit/);
  assert.throws(() => parseCli(['--interval', '0']), /--interval/);
  assert.throws(() => parseCli(['--timeout', 'NaN']), /--timeout/);
  assert.throws(() => parseCli(['--api', 'file:///tmp/api']), /http/);
  assert.throws(() => parseCli(['--watermark', 'same.json', '--dead-letter', 'same.json']), /不能使用同一个文件/);
});

test('watermark is atomic, identity-bound, and corrupt input is backed up', () => {
  const dir = temporaryDirectory();
  try {
    const file = path.join(dir, 'state.watermark.json');
    const expected = emptyWatermark(identity());
    expected.lastAssetId = 42;
    saveWatermark(file, expected);
    assert.deepEqual(loadWatermark(file, identity()), expected);
    assert.equal(fs.readdirSync(dir).some((name) => name.endsWith('.tmp')), false);
    assert.throws(() => loadWatermark(file, identity('D:\\other\\sessions.db')), /身份不匹配/);

    fs.writeFileSync(file, '{broken', 'utf8');
    assert.throws(() => loadWatermark(file, identity()), /已备份/);
    assert.equal(fs.existsSync(`${file}.corrupt.bak`), true);
    assert.equal(fs.readFileSync(`${file}.corrupt.bak`, 'utf8'), '{broken');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('retry policy fails fast on ordinary 4xx and retries 5xx/network failures', async () => {
  let calls = 0;
  await assert.rejects(
    withRetry(async () => {
      calls += 1;
      throw new HttpResponseError('bad request', 400);
    }, 4, undefined, async () => {}),
    /bad request/,
  );
  assert.equal(calls, 1);

  calls = 0;
  const response = await withRetry(async () => {
    calls += 1;
    if (calls < 3) throw new HttpResponseError('unavailable', 503);
    return 'ok';
  }, 4, undefined, async () => {});
  assert.equal(response, 'ok');
  assert.equal(calls, 3);

  calls = 0;
  await withRetry(async () => {
    calls += 1;
    if (calls === 1) throw new RetryableRequestError('socket reset');
    return undefined;
  }, 4, undefined, async () => {});
  assert.equal(calls, 2);
});

test('checkpoint query applies SQL cursor with timestamp and ID tie-breaker', () => {
  const db = new DatabaseSync(':memory:');
  try {
    db.exec(`
      CREATE TABLE task_checkpoints (
        id TEXT PRIMARY KEY,
        request TEXT,
        status TEXT,
        stage_states TEXT,
        created_at TEXT,
        updated_at TEXT
      );
    `);
    const insert = db.prepare(`INSERT INTO task_checkpoints VALUES (?, '{}', 'done', '{}', ?, ?)`);
    insert.run('b', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z');
    insert.run('a', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z');
    insert.run('c', '2026-01-02T00:00:00Z', '2026-01-02T00:00:00Z');

    const wm = emptyWatermark(identity());
    assert.deepEqual(fetchCheckpointBatch(db, wm, 2).map((row) => row.id), ['a', 'b']);
    wm.lastCheckpointAt = '2026-01-01T00:00:00Z';
    wm.lastCheckpointId = 'a';
    assert.deepEqual(fetchCheckpointBatch(db, wm, 10).map((row) => row.id), ['b', 'c']);
  } finally {
    db.close();
  }
});

test('HTTP timeout is retryable and ordinary 4xx is not', async () => {
  const server = http.createServer((request, response) => {
    if (request.url === '/slow/api/v1/ingest') {
      response.writeHead(200, { 'Content-Type': 'application/json' });
      response.write('{');
      setTimeout(() => response.end('}'), 100);
      return;
    }
    response.writeHead(400, { 'Content-Type': 'application/json' });
    response.end('{"error":"invalid"}');
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const address = server.address();
  assert(address && typeof address !== 'string');
  const base = `http://127.0.0.1:${address.port}`;
  const baseOptions = parseCli(['--api', base, '--token', 'token', '--timeout', '1']);
  try {
    await assert.rejects(postIngest(baseOptions, { assets: [] }), (error: unknown) => {
      return error instanceof HttpResponseError && error.status === 400 && !error.retryable;
    });
    const slowOptions: CliOptions = { ...baseOptions, api: `${base}/slow`, timeout: 0.02 };
    await assert.rejects(postIngest(slowOptions, { assets: [] }), RetryableRequestError);
  } finally {
    await new Promise<void>((resolve, reject) => server.close((error) => error ? reject(error) : resolve()));
  }
});

test('invalid asset creates a recovery barrier and resumes after source repair', async () => {
  const dir = temporaryDirectory();
  const dbFile = path.join(dir, 'sessions.db');
  const watermark = path.join(dir, 'sync.watermark.json');
  const deadLetter = path.join(dir, 'sync.dead-letter.ndjson');
  const writer = new DatabaseSync(dbFile);
  writer.exec(`
    CREATE TABLE sessions (
      id INTEGER PRIMARY KEY,
      name TEXT,
      query TEXT,
      targets TEXT,
      asset_count INTEGER,
      created_at TEXT
    );
    CREATE TABLE assets (
      id INTEGER PRIMARY KEY,
      session_id INTEGER,
      data TEXT,
      created_at TEXT,
      is_raw INTEGER
    );
    INSERT INTO sessions VALUES (1, 'scan', 'must-not-be-vendor', 'example.com', 3, '2026-01-01');
    INSERT INTO assets VALUES (1, 1, '{"host":"one.example"}', '2026-01-01', 0);
    INSERT INTO assets VALUES (2, 1, '{broken', '2026-01-01', 0);
    INSERT INTO assets VALUES (3, 1, '{"host":"three.example"}', '2026-01-01', 0);
  `);
  writer.close();

  const bodies: Array<Record<string, unknown>> = [];
  const server = http.createServer((request, response) => {
    let raw = '';
    request.setEncoding('utf8');
    request.on('data', (chunk) => { raw += chunk; });
    request.on('end', () => {
      bodies.push(JSON.parse(raw) as Record<string, unknown>);
      response.writeHead(200, { 'Content-Type': 'application/json' });
      const count = Array.isArray(bodies.at(-1)?.assets) ? (bodies.at(-1)?.assets as unknown[]).length : 0;
      response.end(JSON.stringify({ inserted: count, updated: 0, total: count }));
    });
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const address = server.address();
  assert(address && typeof address !== 'string');
  const args = [
    '--db', dbFile,
    '--api', `http://127.0.0.1:${address.port}`,
    '--token', 'token',
    '--source', 'recovery-test',
    '--watermark', watermark,
    '--dead-letter', deadLetter,
    '--batch', '10',
  ];

  try {
    await assert.rejects(main([...args, '--full']), /水位停留在 1/);
    const first = loadWatermark(watermark, {
      database: fs.realpathSync.native(dbFile),
      api: `http://127.0.0.1:${address.port}`,
      source: 'recovery-test',
      includeRaw: false,
    });
    assert.equal(first.lastAssetId, 1);
    const dead = JSON.parse(fs.readFileSync(deadLetter, 'utf8').trim()) as Record<string, any>;
    assert.equal(dead.kind, 'asset');
    assert.equal(dead.cursor.id, 2);
    assert.equal('vendor' in bodies[0], false);

    const repair = new DatabaseSync(dbFile);
    repair.prepare(`UPDATE assets SET data = ? WHERE id = 2`).run('{"host":"two.example"}');
    repair.close();
    await main(args);
    assert.equal(loadWatermark(watermark, first.identity).lastAssetId, 3);
    assert.equal(bodies.flatMap((body) => body.assets as unknown[]).length, 3);
    await main([...args, '--from-id', '5']);
    assert.equal(loadWatermark(watermark, first.identity).lastAssetId, 5);
  } finally {
    await new Promise<void>((resolve, reject) => server.close((error) => error ? reject(error) : resolve()));
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
