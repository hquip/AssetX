import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { after, test } from 'node:test';

const temp = fs.mkdtempSync(path.join(os.tmpdir(), 'assetx-ingest-retry-'));
process.env.NODE_ENV = 'test';
process.env.DB_PATH = path.join(temp, 'test.db');
const { db } = await import('../db');
const { ingestBatch } = await import('./ingest');

after(() => {
  db.close();
  fs.rmSync(temp, { recursive: true, force: true });
});

test('ingest retries a transient external SQLite writer lock', async () => {
  const lockScript = `
    import { DatabaseSync } from 'node:sqlite';
    const db = new DatabaseSync(${JSON.stringify(process.env.DB_PATH)});
    db.exec('BEGIN IMMEDIATE');
    setTimeout(() => { db.exec('COMMIT'); db.close(); }, 220);
  `;
  const child = spawn(process.execPath, ['--input-type=module', '-e', lockScript], {
    stdio: 'ignore',
  });
  const childExit = new Promise<void>((resolve) => child.once('exit', () => resolve()));
  await new Promise((resolve) => setTimeout(resolve, 50));
  const started = Date.now();
  const result = await ingestBatch({
    source: 'retry-test',
    task: { ext_id: 'retry-task', name: 'Retry test', status: 'done', found: 1 },
    assets: [{ host: 'retry-lock.internal', url: 'https://retry-lock.internal/' }],
  });
  await childExit;
  assert.equal(result.inserted, 1);
  assert.ok(Date.now() - started >= 150);
  assert.equal(
    (db.prepare("SELECT COUNT(*) c FROM assets WHERE host='retry-lock.internal'").get() as any).c,
    1,
  );
});
