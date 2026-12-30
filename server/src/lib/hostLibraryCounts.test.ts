import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { after, test } from 'node:test';

const temp = fs.mkdtempSync(path.join(os.tmpdir(), 'assetx-host-counts-'));
process.env.NODE_ENV = 'test';
process.env.DB_PATH = path.join(temp, 'test.db');
const { db } = await import('../db');
const { initializeLibraryCounts, refreshLibraryCounts, storedLibraryCounts } = await import(
  './hostLibraryCounts'
);
const { libraryStats, ruleMatchCountsByHost } = await import('../routes/library');
after(() => {
  db.close();
  fs.rmSync(temp, { recursive: true, force: true });
});

let seq = 0;
const asset = (host: string | null) =>
  Number(
    db
      .prepare('INSERT INTO assets(dedup_key,host,domain,url) VALUES(?,?,?,?)')
      .run(
        'counts-' + ++seq,
        host,
        host ? 'shared.test' : null,
        host ? 'https://' + host + '/' + seq : null,
      ).lastInsertRowid,
  );
const one = asset('one.shared.test');
const two = asset('two.shared.test');
const external =
  db.prepare(`INSERT INTO external_urls(asset_id,source,url,host,relation,first_seen,last_seen)
  VALUES(?,'test',?,'outside.test','external',datetime('now'),datetime('now'))`);
const js =
  db.prepare(`INSERT INTO asset_javascript(asset_id,source,url,host,is_key,first_seen,last_seen)
  VALUES(?,'test',?,'one.shared.test',?,datetime('now'),datetime('now'))`);
external.run(one, 'https://outside.test/initial');
js.run(one, 'https://one.shared.test/main.js', 1);
const stats = () => libraryStats(['one.shared.test', 'two.shared.test'], '1=1', []);

test('bootstrap retains invalidations raised by ingestion during its read snapshot', async () => {
  db.exec('DELETE FROM host_library_dirty');
  const other = new DatabaseSync(process.env.DB_PATH!);
  const prepare = db.prepare;
  let wrote = false;
  db.prepare = function (sql: string) {
    const statement = prepare.call(db, sql);
    if (sql.includes('CROSS JOIN external_urls')) {
      const all = statement.all.bind(statement);
      statement.all = (...p: any[]) => {
        const rows = all(...p);
        if (!wrote) {
          wrote = true;
          other
            .prepare(
              `INSERT INTO external_urls(asset_id,source,url,host,relation,first_seen,last_seen)
          VALUES(?,'test','https://outside.test/concurrent','outside.test','external',datetime('now'),datetime('now'))`,
            )
            .run(one);
        }
        return rows;
      };
    }
    return statement;
  };
  try {
    await initializeLibraryCounts();
  } finally {
    db.prepare = prepare;
    other.close();
  }
  assert.equal(wrote, true);
  assert.equal(storedLibraryCounts(['one.shared.test']).has('one.shared.test'), false);
  assert.equal(stats()[0].external_count, 2);
  refreshLibraryCounts(25);
  assert.equal(storedLibraryCounts(['one.shared.test']).get('one.shared.test')?.external_count, 2);
  assert.equal(
    stats()[1].external_count,
    1,
    'missing structured data retains the same-domain fallback',
  );
});

test('external changes, key-JS changes and asset moves never serve dirty stored counts', () => {
  const id = Number(external.run(one, 'https://outside.test/new').lastInsertRowid);
  assert.equal(storedLibraryCounts(['one.shared.test']).size, 0);
  assert.equal(stats()[0].external_count, 3);
  refreshLibraryCounts();
  db.prepare('UPDATE external_urls SET asset_id=? WHERE id=?').run(two, id);
  assert.equal(storedLibraryCounts(['one.shared.test', 'two.shared.test']).size, 0);
  assert.deepEqual(
    stats().map((x) => x.external_count),
    [2, 1],
  );
  refreshLibraryCounts();
  const jid = Number(js.run(one, 'https://one.shared.test/optional.js', 0).lastInsertRowid);
  assert.equal(
    storedLibraryCounts(['one.shared.test']).get('one.shared.test')?.javascript_count,
    1,
  );
  db.prepare('UPDATE asset_javascript SET is_key=1 WHERE id=?').run(jid);
  assert.equal(storedLibraryCounts(['one.shared.test']).size, 0);
  assert.equal(stats()[0].javascript_count, 2);
  refreshLibraryCounts();
  db.prepare("UPDATE assets SET host='moved.shared.test' WHERE id=?").run(one);
  assert.equal(storedLibraryCounts(['one.shared.test', 'moved.shared.test']).size, 0);
  refreshLibraryCounts();
  assert.equal(
    storedLibraryCounts(['moved.shared.test']).get('moved.shared.test')?.external_count,
    2,
  );
  db.prepare('DELETE FROM assets WHERE id=?').run(one);
  assert.equal(storedLibraryCounts(['moved.shared.test']).size, 0);
  refreshLibraryCounts();
  assert.deepEqual(storedLibraryCounts(['moved.shared.test']).get('moved.shared.test'), {
    external_count: 0,
    javascript_count: 0,
  });
});

test('a concurrent commit rejects refresh and leaves the dirty flag for retry', () => {
  external.run(two, 'https://outside.test/race');
  const other = new DatabaseSync(process.env.DB_PATH!);
  const prepare = db.prepare;
  let wrote = false;
  db.prepare = function (sql: string) {
    const s = prepare.call(db, sql);
    if (sql.includes('FROM json_each(?) h')) {
      const all = s.all.bind(s);
      s.all = (...p: any[]) => {
        const rows = all(...p);
        if (!wrote) {
          wrote = true;
          other
            .prepare(
              `INSERT INTO external_urls(asset_id,source,url,host,relation,first_seen,last_seen)
          VALUES(?,'test','https://outside.test/race2','outside.test','external',datetime('now'),datetime('now'))`,
            )
            .run(two);
        }
        return rows;
      };
    }
    return s;
  };
  try {
    assert.throws(() => refreshLibraryCounts());
  } finally {
    db.prepare = prepare;
    other.close();
  }
  assert.equal(wrote, true);
  assert.equal(storedLibraryCounts(['two.shared.test']).size, 0);
  refreshLibraryCounts();
  assert.equal(storedLibraryCounts(['two.shared.test']).get('two.shared.test')?.external_count, 3);
});

test('native rule counts keep linked ownership, orphan fallback, case folding and JS whitespace', () => {
  const own = asset('rules.test'),
    foreign = asset('foreign.test'),
    blank = asset('\t\u3000'),
    empty = asset(null);
  const upper = asset('CASE.test'),
    lower = asset('case.test');
  const add =
    db.prepare(`INSERT INTO hae_rule_matches(asset_id,rule_key,group_name,rule_name,source,host,matched_value,observed_at,dedup_key)
    VALUES(?,'test','test','test','test',?,'test',datetime('now'),?)`);
  const match = (id: number | null, host: string) => add.run(id, host, 'rule-' + ++seq);
  match(own, 'foreign.test');
  match(foreign, 'rules.test');
  match(null, 'rules.test');
  match(blank, 'rules.test');
  match(empty, 'rules.test');
  match(upper, 'CASE.test');
  match(lower, 'case.test');
  let counts = ruleMatchCountsByHost(['rules.test', 'CASE.test', 'case.test']);
  assert.equal(counts.get('rules.test'), 4);
  assert.equal(counts.get('case.test'), 2);
  counts = ruleMatchCountsByHost(['rules.test', '\t\u3000']);
  assert.equal(
    counts.get('rules.test'),
    3,
    'a requested blank host is counted via its linked assets only',
  );
  assert.equal(counts.get('\t\u3000'), 1);
});
