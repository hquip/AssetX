import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { after, test } from 'node:test';
import Fastify from 'fastify';

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'assetx-performance-'));
process.env.NODE_ENV = 'test';
process.env.DB_PATH = path.join(dir, 'test.db');
const { db } = await import('../db');
const { hashPassword, signToken, digestAiToken } = await import('../auth');
const { flushDirty, calibratePathSummaries } = await import('./hostSummary');
const libraryRoutes = (await import('../routes/library')).default;
const taskRoutes = (await import('../routes/tasks')).default;
const vendorRoutes = (await import('../routes/vendors')).default;
const statsRoutes = (await import('../routes/stats')).default;
const scopeRoutes = (await import('../routes/scopes')).default;
const aiRoutes = (await import('../routes/ai')).default;
const { libraryStats } = await import('../routes/library');
const app = Fastify({ logger: false });
const pw = await hashPassword('test-password-long-enough');
const a = Number(db.prepare("INSERT INTO vendors(name) VALUES('A')").run().lastInsertRowid);
const b = Number(db.prepare("INSERT INTO vendors(name) VALUES('B')").run().lastInsertRowid);
const addUser = (name: string, role: string, quota: number) => {
  const id = Number(
    db
      .prepare('INSERT INTO users(username,password_hash,role,src_quota) VALUES(?,?,?,?)')
      .run(name, pw, role, quota).lastInsertRowid,
  );
  return {
    id,
    headers: { authorization: `Bearer ${signToken({ uid: id, username: name, role }, pw)}` },
  };
};
const admin = addUser('admin-test', 'admin', -1);
const viewer = addUser('viewer-test', 'viewer', 1);
const addAiToken = (id: number, suffix: string, scopes: string[]) => {
  const token = 'xai_fixture_' + suffix;
  db.prepare('UPDATE users SET ai_access_enabled=1 WHERE id=?').run(id);
  const result = db
    .prepare(
      `INSERT INTO ai_api_tokens(user_id,token_hash,token_hint,name,scopes,expires_at)
    VALUES(?,?,?,'test',?,?)`,
    )
    .run(
      id,
      digestAiToken(token),
      suffix,
      JSON.stringify(scopes),
      new Date(Date.now() + 3_600_000).toISOString(),
    );
  return { id: Number(result.lastInsertRowid), headers: { authorization: 'Bearer ' + token } };
};
const adminAi = addAiToken(admin.id, 'admin', ['assets:read', 'metadata:read']);
const viewerAi = addAiToken(viewer.id, 'viewer', ['assets:read', 'metadata:read']);
db.prepare('INSERT INTO user_vendors(user_id,vendor_id) VALUES(?,?)').run(viewer.id, a);
const insert = db.prepare(`INSERT INTO assets(dedup_key,host,domain,url,title,risk,vendor_id,type)
  VALUES(?,?,?,?,?,?,?,'web')`);
const own = Number(
  insert.run('a', 'a.example.test', 'example.test', 'https://a.example.test/', 'Home A', 'high', a)
    .lastInsertRowid,
);
insert.run(
  'b',
  'b.example.test',
  'example.test',
  'https://b.example.test/',
  'Home B',
  'critical',
  b,
);
db.prepare(
  `INSERT INTO hae_rule_matches(asset_id,rule_key,group_name,rule_name,matched_value,context,metadata,observed_at,dedup_key)
  VALUES(?,'orphan','protected','Secret','test-secret','context','{"secret":true}',datetime('now'),'m1')`,
).run(own);
db.prepare(
  "INSERT INTO tasks(name,updated_at) VALUES('older','2020-01-01'),('newer','2026-01-01')",
).run();

after(async () => {
  await app.close();
  db.close();
  fs.rmSync(dir, { recursive: true, force: true });
});

test('summary aggregation rolls back on concurrent ingestion and preserves dirty flags', () => {
  flushDirty(10);
  db.prepare("UPDATE assets SET title='changed' WHERE id=?").run(own);
  // Title may not mark summary dirty, so mark this host explicitly for the race.
  db.prepare("INSERT OR IGNORE INTO host_summary_dirty(host) VALUES('a.example.test')").run();
  const other = new DatabaseSync(process.env.DB_PATH!);
  const prepare = db.prepare;
  let changed = false;
  db.prepare = function (sql: string) {
    const statement = prepare.call(db, sql);
    if (sql.includes('SELECT host,') && sql.includes('AS asset_count')) {
      const all = statement.all.bind(statement);
      statement.all = (...args: any[]) => {
        const rows = all(...args);
        if (!changed) {
          changed = true;
          other.prepare("UPDATE assets SET risk='critical' WHERE id=?").run(own);
        }
        return rows;
      };
    }
    return statement;
  };
  try {
    assert.throws(() => flushDirty(1));
  } finally {
    db.prepare = prepare;
    other.close();
  }
  assert.equal(changed, true);
  assert.ok(db.prepare("SELECT 1 FROM host_summary_dirty WHERE host='a.example.test'").get());
  flushDirty(10);
  assert.equal(
    (db.prepare("SELECT risk_score FROM host_summary WHERE host='a.example.test'").get() as any)
      .risk_score,
    4,
  );
});

test('task pagination uses its ordering index', () => {
  const plan = db
    .prepare('EXPLAIN QUERY PLAN SELECT * FROM tasks WHERE 1=1 ORDER BY updated_at DESC LIMIT 30')
    .all();
  assert.match(JSON.stringify(plan), /idx_tasks_updated/);
  assert.doesNotMatch(JSON.stringify(plan), /TEMP B-TREE/);
});

test('historical path summaries are audited before the fast statistics path is enabled', () => {
  db.prepare("UPDATE host_summary SET path_count=path_count+20 WHERE host='a.example.test'").run();
  calibratePathSummaries();
  assert.ok(db.prepare("SELECT 1 FROM host_summary_dirty WHERE host='a.example.test'").get());
  assert.ok(db.prepare("SELECT 1 FROM host_summary_state WHERE key='path_count_v1'").get());
  flushDirty(10);
  assert.equal(
    (db.prepare("SELECT path_count FROM host_summary WHERE host='a.example.test'").get() as any)
      .path_count,
    1,
  );
});

test('clean summaries match live statistics and path edits invalidate them', () => {
  const addPath = db.prepare(`INSERT INTO asset_paths(asset_id,source,url,path,first_seen,last_seen)
    VALUES(?,'test',?,?,datetime('now'),datetime('now'))`);
  const first = Number(addPath.run(own, 'https://a.example.test/', '/').lastInsertRowid);
  addPath.run(own, 'https://a.example.test/login', '/login');
  flushDirty(10);
  const hosts = ['a.example.test', 'b.example.test'];
  const live = () => libraryStats(hosts, '1=1', []);
  const summarized = () => libraryStats(hosts, '1=1', [], undefined, true);
  assert.deepEqual(summarized(), live());
  assert.equal(summarized()[0].path_count, 2);
  addPath.run(own, 'https://a.example.test/new', '/new');
  assert.ok(db.prepare("SELECT 1 FROM host_summary_dirty WHERE host='a.example.test'").get());
  assert.deepEqual(summarized(), live());
  assert.equal(summarized()[0].path_count, 3);
  flushDirty(10);
  db.prepare("UPDATE asset_paths SET path='/new' WHERE id=?").run(first);
  assert.ok(db.prepare("SELECT 1 FROM host_summary_dirty WHERE host='a.example.test'").get());
  assert.deepEqual(summarized(), live());
  assert.equal(summarized()[0].path_count, 2);
  flushDirty(10);
  db.prepare('DELETE FROM asset_paths WHERE asset_id=?').run(own);
  assert.ok(db.prepare("SELECT 1 FROM host_summary_dirty WHERE host='a.example.test'").get());
  assert.deepEqual(summarized(), live());
  assert.equal(summarized()[0].path_count, 1);
  flushDirty(10);
});

test('worker routes keep authentication, vendor boundaries and protected masking', async () => {
  app.get('/api/health', async () => ({ ok: true }));
  await app.register(taskRoutes);
  await app.register(libraryRoutes);
  await app.register(vendorRoutes);
  await app.register(statsRoutes);
  await app.register(scopeRoutes);
  await app.register(aiRoutes);
  await app.ready();
  const list = (
    await app.inject({ url: '/api/asset-library?stats=defer', headers: viewer.headers })
  ).json();
  assert.equal(list.total, 1);
  assert.deepEqual(
    list.items.map((x: any) => x.host),
    ['a.example.test'],
  );
  assert.equal(list.items[0].title, 'changed');
  assert.equal(
    (await app.inject({ url: '/api/asset-library/b.example.test', headers: viewer.headers }))
      .statusCode,
    404,
  );
  const stats = await app.inject({
    method: 'POST',
    url: '/api/asset-library/stats',
    headers: viewer.headers,
    payload: { hosts: ['a.example.test', 'b.example.test'] },
  });
  assert.equal(stats.statusCode, 200);
  assert.deepEqual(
    stats.json().items.map((x: any) => x.host),
    ['a.example.test'],
  );
  const detail = (
    await app.inject({ url: '/api/asset-library/a.example.test', headers: viewer.headers })
  ).json();
  assert.equal(detail.summary.rule_match_count, 1);
  assert.notEqual(detail.rule_matches[0].matched_value, 'test-secret');
  assert.equal(detail.rule_matches[0].context, undefined);
  assert.equal(detail.rule_matches[0].metadata, undefined);
  const full = (
    await app.inject({ url: '/api/asset-library/a.example.test', headers: admin.headers })
  ).json();
  assert.equal(full.rule_matches[0].matched_value, 'test-secret');
  assert.equal((await app.inject({ url: '/api/tasks', headers: viewer.headers })).json().total, 0);
  assert.equal(
    (await app.inject({ url: '/api/tasks', headers: admin.headers })).json().items[0].name,
    'newer',
  );
  const compactVendors = (await app.inject({ url: '/api/vendors', headers: admin.headers })).json();
  assert.equal(compactVendors.items[0].assets, undefined);
  assert.equal(compactVendors.items[0].name !== undefined, true);
  assert.equal(
    (await app.inject({ url: '/api/stats/overview', headers: admin.headers })).statusCode,
    200,
  );
  const restrictedOverview = (
    await app.inject({ url: '/api/stats/overview', headers: viewer.headers })
  ).json();
  assert.equal(restrictedOverview.total, 1);
  assert.equal(restrictedOverview.vendors, 1);
  assert.equal(restrictedOverview.recentTasks.length, 0);
  const sid = Number(
    db.prepare("INSERT INTO scopes(domain,vendor_id) VALUES('example.test',?)").run(a)
      .lastInsertRowid,
  );
  db.prepare('UPDATE assets SET scope_id=? WHERE id=?').run(sid, own);
  const scopeList = (
    await app.inject({ url: '/api/scopes?page=1&size=1', headers: viewer.headers })
  ).json();
  assert.equal(scopeList.items[0].assets, 1);
  assert.equal(scopeList.items[0].vendor_name, 'A');
  const vendorList = (
    await app.inject({ url: '/api/vendors?page=1&size=1', headers: viewer.headers })
  ).json();
  assert.equal(vendorList.items[0].assets, 1);
  assert.equal(vendorList.items[0].scopes, 1);
  assert.equal((await app.inject({ url: '/api/asset-library' })).statusCode, 401);
  assert.equal(
    (await app.inject({ url: '/api/asset-library?size=0', headers: admin.headers })).statusCode,
    400,
  );
});

test('AI read workers retain vendor scope, raw-data permissions and usage tracking', async () => {
  const foreign = db.prepare("SELECT id FROM assets WHERE host='b.example.test'").get() as any;
  const addSource = db.prepare(`INSERT INTO asset_sources(asset_id,source,first_seen,last_seen)
    VALUES(?,?,datetime('now'),datetime('now'))`);
  addSource.run(own, 'fixture-a');
  addSource.run(foreign.id, 'fixture-a');
  addSource.run(own, 'fixture-b');
  const adminOverview = (
    await app.inject({ url: '/api/ai/v1/overview', headers: adminAi.headers })
  ).json();
  assert.deepEqual(Object.fromEntries(adminOverview.sources.map((x: any) => [x.source, x.count])), {
    'fixture-a': 2,
    'fixture-b': 1,
  });
  const ownAssets = (
    await app.inject({ url: '/api/ai/v1/assets', headers: viewerAi.headers })
  ).json();
  assert.equal(ownAssets.total, 1);
  assert.equal(ownAssets.items[0].host, 'a.example.test');
  assert.equal(ownAssets.items[0].raw, undefined);
  assert.equal(
    (await app.inject({ url: '/api/ai/v1/assets/' + foreign.id, headers: viewerAi.headers }))
      .statusCode,
    404,
  );
  assert.equal(
    (await app.inject({ url: '/api/ai/v1/assets?include_raw=true', headers: adminAi.headers }))
      .statusCode,
    403,
  );
  assert.equal(
    (await app.inject({ url: '/api/ai/v1/paths', headers: adminAi.headers })).statusCode,
    403,
  );
  assert.equal(
    (await app.inject({ url: '/api/ai/v1/assets', headers: admin.headers })).statusCode,
    401,
  );
  assert.ok(
    (db.prepare('SELECT last_used_at FROM ai_api_tokens WHERE id=?').get(viewerAi.id) as any)
      .last_used_at,
  );
  const overview = (
    await app.inject({ url: '/api/ai/v1/overview', headers: viewerAi.headers })
  ).json();
  assert.equal(overview.assets, 1);
  db.prepare('UPDATE ai_api_tokens SET enabled=0 WHERE id=?').run(viewerAi.id);
  assert.equal(
    (await app.inject({ url: '/api/ai/v1/assets', headers: viewerAi.headers })).statusCode,
    403,
  );
});

test('reader caches invalidate after another database connection commits', async () => {
  const url = '/api/asset-library?stats=defer&vendor_id=' + a;
  assert.equal((await app.inject({ url, headers: admin.headers })).json().total, 1);
  insert.run(
    'a2',
    'c.example.test',
    'example.test',
    'https://c.example.test/',
    'Home C',
    'info',
    a,
  );
  const updated = (await app.inject({ url, headers: admin.headers })).json();
  assert.equal(updated.total, 2);
  assert.deepEqual(updated.items.map((x: any) => x.host).sort(), [
    'a.example.test',
    'c.example.test',
  ]);
  db.prepare("UPDATE assets SET first_seen='2000-01-01 00:00:00' WHERE id=?").run(own);
  const refreshed = (await app.inject({ url, headers: admin.headers })).json();
  assert.equal(
    refreshed.items.find((x: any) => x.host === 'a.example.test').first_seen,
    '2000-01-01 00:00:00',
  );
  db.prepare('UPDATE users SET enabled=0 WHERE id=?').run(viewer.id);
  assert.equal((await app.inject({ url, headers: viewer.headers })).statusCode, 401);
});

test('a large library scan leaves health and task pagination responsive', async () => {
  // Large fixture with an unindexed text filter forces real SQLite work in the
  // read worker. Never load this synthetic fixture into the production database.
  db.exec('BEGIN');
  try {
    for (let n = 0; n < 40_000; n++)
      insert.run(
        'load' + n,
        `load${n}.test`,
        'test',
        `https://load${n}.test/`,
        'fixture text '.repeat(150),
        'info',
        b,
      );
    db.exec('COMMIT');
  } catch (error) {
    db.exec('ROLLBACK');
    throw error;
  }
  let finished = false;
  const begin = performance.now();
  const heavy = Promise.all([
    app.inject({
      url: '/api/asset-library?stats=defer&q=title:fixture&sort=host&size=1',
      headers: admin.headers,
    }),
    app.inject({
      url: '/api/ai/v1/assets?q=title:fixture&sort=host&size=1',
      headers: adminAi.headers,
    }),
  ]).then((r) => {
    finished = true;
    return r;
  });
  const healthTimes: number[] = [];
  do {
    await new Promise((r) => setTimeout(r, 10));
    const start = performance.now();
    const health = await app.inject('/api/health');
    const tasks = await app.inject({ url: '/api/tasks?size=1', headers: admin.headers });
    healthTimes.push(performance.now() - start);
    assert.equal(health.statusCode, 200);
    assert.equal(tasks.statusCode, 200);
  } while (!finished);
  const results = await heavy;
  for (const result of results) {
    assert.equal(result.statusCode, 200, result.body);
    assert.equal(result.json().total, 40_000);
  }
  assert.ok(healthTimes.length >= 2, 'health must respond repeatedly during the scan');
  assert.ok(Math.max(...healthTimes) < 250, JSON.stringify(healthTimes));
  console.log(
    JSON.stringify({
      libraryScanMs: Math.round(performance.now() - begin),
      healthAndTasksMaxMs: Math.round(Math.max(...healthTimes)),
      samples: healthTimes.length,
    }),
  );
});
