import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { after, test } from 'node:test';

const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'assetx-ownership-'));
process.env.DB_PATH = path.join(tempDir, 'test.db');
process.env.NODE_ENV = 'test';
const { db } = await import('../db');
const { ingestBatch } = await import('./ingest');
const { ensureScope, ensureVendor } = await import('./store');

after(() => {
  db.close();
  fs.rmSync(tempDir, { recursive: true, force: true });
});

test('mixed saved results retain existing scope owners and a single stable task', async () => {
  const owner = ensureVendor('Existing owner');
  const defaults = ensureVendor('Default owner');
  const sid = ensureScope('owned.example.test', owner);
  const task = {
    ext_id: 'saved-ownership',
    name: 'Saved results',
    status: 'failed' as const,
    found: 2,
    progress: 100,
  };
  const input = {
    source: 'saved-import',
    vendor_id: defaults,
    task,
    assets: [
      { url: 'https://a.owned.example.test/', scope: 'owned.example.test' },
      { url: 'https://a.new.example.test/', scope: 'new.example.test' },
    ],
  };
  const first = await ingestBatch(input);
  const second = await ingestBatch(input);
  assert.equal(first.inserted, 2);
  assert.equal(second.updated, 2);
  assert.equal(first.task_id, second.task_id);
  const owned = db
    .prepare("SELECT vendor_id,scope_id,task_id FROM assets WHERE host='a.owned.example.test'")
    .get() as any;
  assert.equal(owned.vendor_id, owner);
  assert.equal(owned.scope_id, sid);
  assert.equal(owned.task_id, first.task_id);
  const created = db
    .prepare("SELECT vendor_id,task_id FROM assets WHERE host='a.new.example.test'")
    .get() as any;
  assert.equal(created.vendor_id, defaults);
  assert.equal(created.task_id, first.task_id);
  assert.equal(
    (db.prepare('SELECT vendor_id FROM scopes WHERE id=?').get(sid) as any).vendor_id,
    owner,
  );
  assert.deepEqual(
    { ...(db.prepare('SELECT status,found FROM tasks WHERE id=?').get(first.task_id) as any) },
    { status: 'failed', found: 2 },
  );
});

test('scope identifiers and inferred domain scopes inherit their existing owner', async () => {
  const owner = ensureVendor('Inherited owner');
  const defaults = ensureVendor('Other default');
  const sid = ensureScope('ownership-fixture.internal', owner);
  const result = await ingestBatch({
    source: 'inherit-import',
    vendor_id: defaults,
    assets: [
      { url: 'https://scope-id.ownership-fixture.internal/', scope_id: sid },
      { url: 'https://inferred.ownership-fixture.internal/' },
      { url: 'https://null-vendor.ownership-fixture.internal/', vendor_id: null },
    ],
  });
  assert.equal(result.inserted, 3);
  for (const row of db
    .prepare("SELECT vendor_id,scope_id FROM assets WHERE source='inherit-import'")
    .all() as any[]) {
    assert.equal(row.vendor_id, owner);
    assert.equal(row.scope_id, sid);
  }
});

test('explicit per-asset vendor mismatches still reject and roll back', async () => {
  const owner = ensureVendor('Strict owner');
  const wrong = ensureVendor('Wrong owner');
  const sid = ensureScope('strict.example.test', owner);
  for (const assignment of [{ vendor_id: wrong }, { vendor: 'Wrong owner' }]) {
    await assert.rejects(
      () =>
        ingestBatch({
          source: 'strict-import',
          task: { ext_id: 'strict-rejected', name: 'Rejected' },
          assets: [{ url: 'https://reject.strict.example.test/', scope_id: sid, ...assignment }],
        }),
      /scope_id does not belong to vendor_id/,
    );
  }
  assert.equal(
    (db.prepare("SELECT COUNT(*) n FROM assets WHERE source='strict-import'").get() as any).n,
    0,
  );
  assert.equal(
    (db.prepare("SELECT COUNT(*) n FROM tasks WHERE ext_id='strict-rejected'").get() as any).n,
    0,
  );
  assert.equal(
    (db.prepare('SELECT vendor_id FROM scopes WHERE id=?').get(sid) as any).vendor_id,
    owner,
  );
});

test('explicit batch scope with mismatched vendor still rejects', async () => {
  const owner = ensureVendor('Batch scope owner');
  const wrong = ensureVendor('Wrong batch owner');
  const sid = ensureScope('batch-scope.example.test', owner);
  await assert.rejects(
    () =>
      ingestBatch({
        source: 'batch-scope-import',
        vendor_id: wrong,
        scope: 'batch-scope.example.test',
        assets: [{ url: 'https://reject.batch-scope.example.test/' }],
      }),
    /scope_id does not belong to vendor_id/,
  );
  assert.equal(
    (db.prepare("SELECT COUNT(*) n FROM assets WHERE source='batch-scope-import'").get() as any).n,
    0,
  );
  assert.equal(
    (db.prepare('SELECT vendor_id FROM scopes WHERE id=?').get(sid) as any).vendor_id,
    owner,
  );
});

test('matching explicit assignments remain valid and dangling references reject', async () => {
  const owner = ensureVendor('Matching owner');
  const sid = ensureScope('matching.example.test', owner);
  const result = await ingestBatch({
    source: 'matching-import',
    assets: [{ url: 'https://ok.matching.example.test/', vendor_id: owner, scope_id: sid }],
  });
  assert.equal(result.inserted, 1);
  await assert.rejects(
    () =>
      ingestBatch({
        source: 'missing-import',
        assets: [{ host: 'missing.example.test', vendor_id: 999999 }],
      }),
    /vendor_id not found/,
  );
  await assert.rejects(
    () =>
      ingestBatch({
        source: 'missing-import',
        assets: [{ host: 'missing.example.test', scope_id: 999999 }],
      }),
    /scope_id not found/,
  );
});
