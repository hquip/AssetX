import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { after, test } from 'node:test';
import { primaryAssetOrderSql, PRIMARY_ASSET_INDEX_NAME } from './assetRepresentative';

const temp = fs.mkdtempSync(path.join(os.tmpdir(), 'assetx-representative-'));
process.env.NODE_ENV = 'test';
process.env.DB_PATH = path.join(temp, 'test.db');
const { db } = await import('../db');
const { libraryStats } = await import('../routes/library');
after(() => {
  db.close();
  fs.rmSync(temp, { recursive: true, force: true });
});

const insert =
  db.prepare(`INSERT INTO assets(dedup_key,host,domain,url,title,risk,status_code,last_seen)
  VALUES(?,?,?,?,?,?,?,?)`);
let sequence = 0;
const add = (
  host: string,
  url: string | null,
  title: string | null,
  risk = 'info',
  status = 200,
  time = '2026-01-01',
) =>
  Number(
    insert.run(
      'rep-' + ++sequence,
      host,
      host.endsWith('.shared.test') ? 'shared.test' : host,
      url,
      title,
      risk,
      status,
      time,
    ).lastInsertRowid,
  );
const selectSql = `SELECT px.id FROM assets px WHERE px.host=? ORDER BY ${primaryAssetOrderSql('px')} LIMIT 1`;
const chosen = (host: string) => (db.prepare(selectSql).get(host) as any).id;

test('representative selection uses the ranking index without sorting all host assets', () => {
  const plan = JSON.stringify(db.prepare('EXPLAIN QUERY PLAN ' + selectSql).all('plan.test'));
  assert.ok(plan.includes(PRIMARY_ASSET_INDEX_NAME), plan);
  assert.doesNotMatch(plan, /TEMP B-TREE/);
});

test('real pages precede static files while the aggregate retains critical risk', () => {
  const home = add('static.test', 'https://static.test/', 'Home');
  add('static.test', 'https://static.test/app.JS?v=2', 'Bundle', 'critical', 200, '2026-12-01');
  assert.equal(chosen('static.test'), home);
  assert.equal(
    (
      db
        .prepare(
          "SELECT MAX(CASE risk WHEN 'critical' THEN 4 ELSE 0 END) c FROM assets WHERE host='static.test'",
        )
        .get() as any
    ).c,
    4,
  );
});

test('ranking keeps risk, title, URL, status, recency and id priorities after writes', () => {
  add('ranking.test', 'https://ranking.test/new', null, 'high', 200, '2026-12-01');
  const titled = add(
    'ranking.test',
    'https://ranking.test/old',
    'Title',
    'high',
    404,
    '2020-01-01',
  );
  assert.equal(chosen('ranking.test'), titled);
  const healthy = add(
    'ranking.test',
    'https://ranking.test/healthy',
    'Title',
    'high',
    200,
    '2019-01-01',
  );
  assert.equal(chosen('ranking.test'), healthy);
  const recent = add(
    'ranking.test',
    'https://ranking.test/recent',
    'Title',
    'high',
    200,
    '2021-01-01',
  );
  assert.equal(chosen('ranking.test'), recent);
  const sameDate = add(
    'ranking.test',
    'https://ranking.test/tie',
    'Title',
    'high',
    200,
    '2021-01-01',
  );
  assert.equal(chosen('ranking.test'), sameDate);
  const domain = add('ranking.test', null, null, 'critical');
  assert.equal(chosen('ranking.test'), domain);
  db.prepare("UPDATE assets SET risk='low' WHERE id=?").run(domain);
  assert.equal(chosen('ranking.test'), sameDate);
  db.prepare("UPDATE assets SET url='https://ranking.test/file.CSS?q=1' WHERE id=?").run(sameDate);
  assert.equal(chosen('ranking.test'), recent);
  db.prepare('DELETE FROM assets WHERE id=?').run(recent);
  assert.equal(chosen('ranking.test'), healthy);
});

test('scalar counts deduplicate across assets and preserve the missing-external fallback', () => {
  const first = add('one.shared.test', 'https://one.shared.test/', 'One');
  const second = add('one.shared.test', 'https://one.shared.test/login', 'Login');
  add('two.shared.test', 'https://two.shared.test/', 'Two');
  const external =
    db.prepare(`INSERT INTO external_urls(asset_id,source,url,host,relation,first_seen,last_seen)
    VALUES(?,'test',?,'external.test','external',datetime('now'),datetime('now'))`);
  external.run(first, 'https://external.test/shared');
  external.run(second, 'https://external.test/shared');
  external.run(first, 'https://external.test/unique');
  const js =
    db.prepare(`INSERT INTO asset_javascript(asset_id,source,url,host,is_key,first_seen,last_seen)
    VALUES(?,'test',?,'one.shared.test',?,datetime('now'),datetime('now'))`);
  js.run(first, 'https://one.shared.test/shared.js', 1);
  js.run(second, 'https://one.shared.test/shared.js', 1);
  js.run(first, 'https://one.shared.test/unimportant.js', 0);
  const stats = libraryStats(['one.shared.test', 'two.shared.test'], '1=1', []);
  assert.equal(stats[0].path_count, 2);
  assert.equal(stats[0].external_count, 2);
  assert.equal(stats[0].javascript_count, 1);
  assert.equal(stats[1].external_count, 2);
  assert.equal(stats[1].javascript_count, 0);
});
