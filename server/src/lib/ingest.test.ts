import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { after, test } from 'node:test';

const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'assetx-ingest-'));
process.env.DB_PATH = path.join(tempDir, 'test.db');

const { db } = await import('../db');
const { IngestBody, ingestBatch, isStaticAssetPayload } = await import('./ingest');
const { backfillLegacyIntelligence } = await import('./intelligence');

after(() => {
  db.close();
  fs.rmSync(tempDir, { recursive: true, force: true });
});

test('ingest updates a stable asset without erasing prior metadata', async () => {
  const first = await ingestBatch({
    source: 'scan',
    task: { ext_id: 'session-1', name: 'Session', found: 10, status: 'done', progress: 100 },
    assets: [{ url: 'https://a.example.com', title: 'Old', server: 'nginx', tags: ['first'] }],
  });
  const second = await ingestBatch({
    source: 'scan',
    task: { ext_id: 'session-1', name: 'Session', found: 10, status: 'done', progress: 100 },
    assets: [{ url: 'https://a.example.com/', title: 'New', tags: ['second'] }],
  });

  assert.equal(first.inserted, 1);
  assert.equal(second.updated, 1);
  assert.equal((db.prepare('SELECT COUNT(*) c FROM assets').get() as any).c, 1);
  const asset = db.prepare('SELECT title,server,tags FROM assets').get() as any;
  assert.equal(asset.title, 'New');
  assert.equal(asset.server, 'nginx');
  assert.deepEqual(JSON.parse(asset.tags), ['first', 'second']);
  assert.equal((db.prepare('SELECT found FROM tasks').get() as any).found, 10);
});

test('ingest rejects blank scopes and dangling references', async () => {
  assert.equal(IngestBody.safeParse({ scope: '   ', assets: [] }).success, false);
  await assert.rejects(
    () => ingestBatch({ source: 'scan', vendor_id: 9999, assets: [] }),
    /vendor_id not found/,
  );
});

test('ingest aggregates sources and persists mapping observations, changes and facts', async () => {
  const firstAsset = {
    url: 'https://intel.example.net/admin?x=1',
    title: 'Old console',
    status_code: 200,
    ip: '192.0.2.10',
    server: 'nginx',
    frameworks: ['React'],
    cname: 'edge.example.net',
    cert: { issuer: 'Example CA', serial_number: '01' },
    risk: 'info' as const,
    extra: {
      product: 'OpenResty',
      dns: {
        A: ['192.0.2.10'],
        AAAA: ['2001:db8::10'],
        MX: ['mail.example.net'],
        TXT: ['v=spf1 -all'],
      },
      links: [
        'https://intel.example.net/health',
        'https://api.example.net/v1',
        'https://cdn.other.net/app.js',
      ],
    },
  };
  const secondAsset = {
    ...firstAsset,
    title: 'New console',
    status_code: 403,
    ip: '192.0.2.11',
    server: 'Apache',
    frameworks: ['Vue'],
    risk: 'high' as const,
  };

  const first = await ingestBatch({ source: 'scanner-a', assets: [firstAsset] });
  const second = await ingestBatch({ source: 'scanner-b', assets: [firstAsset] });
  const changed = await ingestBatch({ source: 'scanner-b', assets: [secondAsset] });
  const repeated = await ingestBatch({ source: 'scanner-b', assets: [secondAsset] });
  assert.equal(first.inserted, 1);
  assert.equal(second.updated, 1);
  assert.equal(changed.updated, 1);
  assert.equal(repeated.updated, 1);

  const asset = db
    .prepare("SELECT id,dedup_key FROM assets WHERE host='intel.example.net'")
    .get() as any;
  assert.ok(asset?.id);
  assert.equal(
    (db.prepare("SELECT COUNT(*) c FROM assets WHERE host='intel.example.net'").get() as any).c,
    1,
  );

  const sources = db
    .prepare('SELECT source,seen_count FROM asset_sources WHERE asset_id=? ORDER BY source')
    .all(asset.id)
    .map((row) => ({ ...(row as any) }));
  assert.deepEqual(sources, [
    { source: 'scanner-a', seen_count: 1 },
    { source: 'scanner-b', seen_count: 3 },
  ]);
  assert.equal(
    (db.prepare('SELECT COUNT(*) c FROM asset_observations WHERE asset_id=?').get(asset.id) as any)
      .c,
    3,
  );

  const changedFields = new Set(
    (
      db.prepare('SELECT field_name FROM asset_changes WHERE asset_id=?').all(asset.id) as any[]
    ).map((row) => row.field_name),
  );
  for (const field of ['title', 'status_code', 'ip', 'server', 'risk', 'frameworks']) {
    assert.ok(changedFields.has(field), `missing ${field} change`);
  }

  const paths = db
    .prepare('SELECT url,path FROM asset_paths WHERE asset_id=?')
    .all(asset.id) as any[];
  assert.ok(paths.some((row) => row.path === '/admin?x=1'));
  assert.ok(paths.some((row) => row.path === '/health'));
  const externals = db
    .prepare('SELECT url,relation FROM external_urls WHERE asset_id=?')
    .all(asset.id) as any[];
  assert.ok(
    externals.some(
      (row) => row.url === 'https://api.example.net/v1' && row.relation === 'same_domain',
    ),
  );
  assert.ok(
    externals.some(
      (row) => row.url === 'https://cdn.other.net/app.js' && row.relation === 'external',
    ),
  );

  const facts = db
    .prepare('SELECT category,fact_key,fact_value FROM asset_facts WHERE asset_id=?')
    .all(asset.id) as any[];
  assert.ok(
    facts.some(
      (row) =>
        row.category === 'service' && row.fact_key === 'product' && row.fact_value === 'OpenResty',
    ),
  );
  assert.ok(facts.some((row) => row.category === 'technology' && row.fact_value === 'React'));
  assert.ok(
    facts.some(
      (row) => row.category === 'dns' && row.fact_key === 'a' && row.fact_value === '192.0.2.10',
    ),
  );
  assert.ok(
    facts.some(
      (row) =>
        row.category === 'certificate' &&
        row.fact_key === 'issuer' &&
        row.fact_value === 'Example CA',
    ),
  );
});

test('ingest extracts reported JavaScript, scores key bundles and records hash versions', async () => {
  const first = await ingestBatch({
    source: 'js-collector',
    assets: [
      {
        url: 'https://js.example.net/root/page',
        extra: {
          scripts: [
            {
              src: '/static/app.8f3.js',
              sha256: 'A'.repeat(64),
              size: '4096',
              source_map: '/static/app.8f3.js.map',
              api_count: 12,
            },
            { url: 'https://cdn.other.net/vendor.js', md5: 'B'.repeat(32) },
            { path: '/runtime.js' },
            { path: '/env.js', important: true, hash: { sha1: 'C'.repeat(40) } },
            '/entry.mjs',
            '/not-javascript.css',
          ],
          note: 'tool also found https://js.example.net/main.js?v=1 in response metadata',
        },
      },
    ],
  });
  assert.equal(first.inserted, 1);

  const asset = db.prepare("SELECT id FROM assets WHERE host='js.example.net'").get() as {
    id: number;
  };
  const scripts = db
    .prepare(
      `
    SELECT url,host,file_name,kind,is_key,key_score,reasons,size,content_hash,
      sourcemap_url,endpoint_count,metadata,seen_count
    FROM asset_javascript WHERE asset_id=? ORDER BY url
  `,
    )
    .all(asset.id) as Array<Record<string, any>>;
  assert.equal(scripts.length, 6);
  assert.ok(!scripts.some((row) => row.url.endsWith('.css')));

  const app = scripts.find((row) => row.file_name === 'app.8f3.js')!;
  assert.equal(app.kind, 'classic');
  assert.equal(app.is_key, 1);
  assert.ok(app.key_score >= 50);
  assert.equal(app.size, 4096);
  assert.equal(app.content_hash, 'a'.repeat(64));
  assert.equal(app.sourcemap_url, 'https://js.example.net/static/app.8f3.js.map');
  assert.equal(app.endpoint_count, 12);
  assert.ok((JSON.parse(app.reasons) as string[]).some((reason) => reason.includes('application')));

  const environment = scripts.find((row) => row.file_name === 'env.js')!;
  assert.equal(environment.is_key, 1);
  assert.ok(environment.key_score >= 100);
  assert.equal(environment.content_hash, 'c'.repeat(40));
  assert.equal(scripts.find((row) => row.file_name === 'entry.mjs')?.kind, 'module');
  assert.equal(scripts.find((row) => row.file_name === 'vendor.js')?.is_key, 0);
  assert.equal(
    (
      db
        .prepare(
          `
    SELECT COUNT(*) c FROM asset_javascript_versions v
    JOIN asset_javascript j ON j.id=v.javascript_id WHERE j.asset_id=?
  `,
        )
        .get(asset.id) as any
    ).c,
    3,
  );

  await ingestBatch({
    source: 'js-collector',
    assets: [
      {
        url: 'https://js.example.net/root/page',
        extra: { scripts: [{ src: '/static/app.8f3.js', sha256: 'D'.repeat(64), size: 8192 }] },
      },
    ],
  });
  const current = db
    .prepare(
      `
    SELECT id,content_hash,size,seen_count FROM asset_javascript
    WHERE asset_id=? AND source='js-collector' AND file_name='app.8f3.js'
  `,
    )
    .get(asset.id) as Record<string, any>;
  assert.equal(current.content_hash, 'd'.repeat(64));
  assert.equal(current.size, 8192);
  assert.equal(current.seen_count, 2);
  assert.equal(
    (
      db
        .prepare('SELECT COUNT(*) c FROM asset_javascript_versions WHERE javascript_id=?')
        .get(current.id) as any
    ).c,
    2,
  );

  await ingestBatch({
    source: 'js-collector',
    assets: [
      {
        url: 'https://js.example.net/root/page',
        extra: { scripts: [{ src: '/static/app.8f3.js', sha256: 'D'.repeat(64), size: 8192 }] },
      },
    ],
  });
  assert.equal(
    (
      db
        .prepare('SELECT COUNT(*) c FROM asset_javascript_versions WHERE javascript_id=?')
        .get(current.id) as any
    ).c,
    2,
  );
});

test('JavaScript extraction caps records and stored JSON metadata', async () => {
  const scripts = Array.from({ length: 550 }, (_, index) => ({
    src: `/chunks/chunk-${index}.js`,
    metadata_blob: 'x'.repeat(30_000),
  }));
  await ingestBatch({
    source: 'bounded-js',
    assets: [{ url: 'https://bounded-js.example.invalid/', extra: { js_files: scripts } }],
  });
  const asset = db
    .prepare("SELECT id FROM assets WHERE host='bounded-js.example.invalid'")
    .get() as { id: number };
  assert.equal(
    (db.prepare('SELECT COUNT(*) c FROM asset_javascript WHERE asset_id=?').get(asset.id) as any).c,
    500,
  );
  const rows = db
    .prepare('SELECT reasons,metadata FROM asset_javascript WHERE asset_id=?')
    .all(asset.id) as Array<{ reasons: string; metadata: string }>;
  for (const row of rows) {
    assert.ok(Buffer.byteLength(row.reasons, 'utf8') <= 8 * 1024);
    assert.ok(Buffer.byteLength(row.metadata, 'utf8') <= 16 * 1024);
    assert.doesNotThrow(() => JSON.parse(row.reasons));
    assert.doesNotThrow(() => JSON.parse(row.metadata));
  }
});

test('legacy source and URL backfill is idempotent', () => {
  const inserted = db
    .prepare(
      `
    INSERT INTO assets(type,dedup_key,host,domain,url,risk,source,first_seen,last_seen,extra,raw)
    VALUES('web','legacy-backfill-key','legacy.example.org','example.org','https://legacy.example.org/path?q=1',
      'info','legacy','2024-01-01','2024-01-02',?,?)
  `,
    )
    .run(
      JSON.stringify({
        js_urls: [{ url: '/legacy-main.js', sha256: 'e'.repeat(64), important: true }],
      }),
      JSON.stringify({ scripts: ['https://static.example.org/legacy-runtime.js'] }),
    );
  const assetId = Number(inserted.lastInsertRowid);
  const firstBackfill = backfillLegacyIntelligence(1);
  const secondBackfill = backfillLegacyIntelligence(1);
  assert.ok(firstBackfill.javascript >= 2);
  assert.equal(secondBackfill.javascript, 0);
  assert.equal(secondBackfill.javascriptVersions, 0);
  assert.equal(
    (db.prepare('SELECT COUNT(*) c FROM asset_sources WHERE asset_id=?').get(assetId) as any).c,
    1,
  );
  const path = db
    .prepare('SELECT path,query_string FROM asset_paths WHERE asset_id=?')
    .get(assetId) as any;
  assert.equal(path.path, '/path?q=1');
  assert.equal(path.query_string, 'q=1');
  assert.equal(
    (db.prepare('SELECT COUNT(*) c FROM asset_javascript WHERE asset_id=?').get(assetId) as any).c,
    2,
  );
  assert.equal(
    (
      db
        .prepare(
          `
    SELECT COUNT(*) c FROM asset_javascript_versions v
    JOIN asset_javascript j ON j.id=v.javascript_id WHERE j.asset_id=?
  `,
        )
        .get(assetId) as any
    ).c,
    1,
  );
});

test('static asset detection trusts Content-Type over the file extension', () => {
  // 有类型就只看类型
  assert.equal(
    isStaticAssetPayload({
      url: 'https://h.invalid/theme.php',
      extra: { content_type: 'text/css; charset=utf-8' },
    }),
    true,
  );
  assert.equal(
    isStaticAssetPayload({ url: 'https://h.invalid/x', extra: { content_type: 'IMAGE/PNG' } }),
    true,
  );
  assert.equal(
    isStaticAssetPayload({ url: 'https://h.invalid/x', raw: { content_type: 'font/woff2' } }),
    true,
  );
  assert.equal(
    isStaticAssetPayload({
      url: 'https://h.invalid/x',
      content_type: 'application/vnd.ms-fontobject',
    }),
    true,
  );
  // 后缀像静态资源、类型却不是 → 留下（对象存储目录列表就长这样）
  assert.equal(
    isStaticAssetPayload({
      url: 'https://h.invalid/list.css',
      extra: { content_type: 'application/xml' },
    }),
    false,
  );
  assert.equal(
    isStaticAssetPayload({
      url: 'https://h.invalid/gone.png',
      extra: { content_type: 'text/html' },
    }),
    false,
  );
  // 没给类型才看后缀，且要先剥掉查询串和锚点
  assert.equal(isStaticAssetPayload({ url: 'https://h.invalid/a/app.css?v=1#top' }), true);
  assert.equal(isStaticAssetPayload({ url: 'https://h.invalid/LOGO.PNG' }), true);
  assert.equal(isStaticAssetPayload({ url: 'https://h.invalid/app.js' }), false);
  assert.equal(isStaticAssetPayload({ url: 'https://h.invalid/app.js.map' }), false);
  assert.equal(isStaticAssetPayload({ url: 'https://h.invalid/cssnews' }), false);
  // 没有 URL 的（域名/IP）不在此列，别把整批域名资产误杀
  assert.equal(isStaticAssetPayload({ type: 'domain', host: 'h.invalid' }), false);
  assert.equal(isStaticAssetPayload({ url: '   ' }), false);
  // 站点根地址是主机本身，返回什么类型都要留 —— 生产上 180 台主机首页直接吐图片
  assert.equal(
    isStaticAssetPayload({
      url: 'https://pcookie.h.invalid/',
      extra: { content_type: 'image/gif' },
    }),
    false,
  );
  assert.equal(
    isStaticAssetPayload({
      url: 'https://appwos.h.invalid',
      extra: { content_type: 'image/vnd.microsoft.icon' },
    }),
    false,
  );
  assert.equal(
    isStaticAssetPayload({ url: 'https://h.invalid:8443/', extra: { content_type: 'video/mp4' } }),
    false,
  );
  assert.equal(
    isStaticAssetPayload({
      url: 'https://h.invalid/?from=cdn',
      extra: { content_type: 'image/png' },
    }),
    false,
  );
  // 根地址之外的路径照挡不误
  assert.equal(
    isStaticAssetPayload({
      url: 'https://h.invalid/logo.gif',
      extra: { content_type: 'image/gif' },
    }),
    true,
  );
});

test('ingest drops stylesheets, images and fonts without touching the database', async () => {
  const before = (db.prepare('SELECT COUNT(*) c FROM assets').get() as any).c;
  const result = await ingestBatch({
    source: 'static-guard',
    vendor: 'Static Guard Co',
    assets: [
      {
        url: 'https://sheets.staticguard.invalid/theme.php',
        extra: { content_type: 'text/css; charset=utf-8' },
      },
      { url: 'https://sheets.staticguard.invalid/avatar', extra: { content_type: 'image/png' } },
      { url: 'https://sheets.staticguard.invalid/icon', raw: { content_type: 'font/woff2' } },
      { url: 'https://sheets.staticguard.invalid/clip', content_type: 'video/mp4' },
      { url: 'https://sheets.staticguard.invalid/assets/app.css?v=1' },
      { url: 'https://sheets.staticguard.invalid/logo.PNG' },
      // 被挡下的这条还带着自己的厂商和根域，它们一样不该被建出来
      {
        url: 'https://sheets.staticguard.invalid/skin.css',
        vendor: 'Ghost Static Vendor',
        scope: 'ghostvendor.invalid',
      },
      {
        url: 'https://bucket.staticguard.invalid/list.css',
        extra: { content_type: 'application/xml' },
      },
      { url: 'https://bucket.staticguard.invalid/app.js' },
      { url: 'https://bucket.staticguard.invalid/app.js.map' },
      // 首页返回埋点像素的主机：整台机器就靠这一条进库，不能挡
      { url: 'https://pixel.staticguard.invalid/', extra: { content_type: 'image/gif' } },
    ],
  });

  assert.equal(result.total, 11);
  assert.equal(result.skipped, 7);
  assert.equal(result.inserted, 4);
  assert.equal((db.prepare('SELECT COUNT(*) c FROM assets').get() as any).c, before + 4);
  assert.equal(
    (
      db
        .prepare("SELECT COUNT(*) c FROM assets WHERE host='pixel.staticguard.invalid'")
        .get() as any
    ).c,
    1,
  );
  assert.equal(
    (
      db
        .prepare("SELECT COUNT(*) c FROM assets WHERE host='sheets.staticguard.invalid'")
        .get() as any
    ).c,
    0,
  );
  assert.deepEqual(
    (
      db
        .prepare("SELECT url FROM assets WHERE host='bucket.staticguard.invalid' ORDER BY url")
        .all() as any[]
    ).map((row) => row.url),
    [
      'https://bucket.staticguard.invalid/app.js',
      'https://bucket.staticguard.invalid/app.js.map',
      'https://bucket.staticguard.invalid/list.css',
    ],
  );
  assert.equal(
    (db.prepare("SELECT COUNT(*) c FROM vendors WHERE name='Ghost Static Vendor'").get() as any).c,
    0,
  );
  assert.equal(
    (db.prepare("SELECT COUNT(*) c FROM scopes WHERE domain='ghostvendor.invalid'").get() as any).c,
    0,
  );
});

test('all mapping writes roll back together and oversized JSON remains bounded', async () => {
  await assert.rejects(
    () =>
      ingestBatch({
        source: 'rollback-scanner',
        assets: [
          { url: 'https://rollback.example.dev/path' },
          { url: 'https://invalid-ref.example.dev/', vendor_id: 999_999 },
        ],
      }),
    /vendor_id not found/,
  );
  assert.equal(
    (db.prepare("SELECT COUNT(*) c FROM assets WHERE host='rollback.example.dev'").get() as any).c,
    0,
  );
  assert.equal(
    (
      db
        .prepare("SELECT COUNT(*) c FROM asset_sources WHERE source='rollback-scanner'")
        .get() as any
    ).c,
    0,
  );
  assert.equal(
    (db.prepare("SELECT COUNT(*) c FROM scopes WHERE domain='example.dev'").get() as any).c,
    0,
  );

  await ingestBatch({
    source: 'bounded-scanner',
    assets: [{ url: 'https://bounded.example.dev/', raw: { blob: '界'.repeat(200_000) } }],
  });
  const row = db.prepare("SELECT raw FROM assets WHERE host='bounded.example.dev'").get() as {
    raw: string;
  };
  assert.ok(Buffer.byteLength(row.raw, 'utf8') <= 128 * 1024);
  assert.doesNotThrow(() => JSON.parse(row.raw));
});

// 大批次不能把事件循环焊死 —— 这是 node:sqlite 同步 API + 单连接下前端「死冻十几秒」的
// 直接原因（生产实测单次 ingest 最长 103s，期间所有前端请求一起排队）。
test('large batches commit in slices and let the event loop run in between', async () => {
  const assets = Array.from({ length: 3000 }, (_, index) => ({
    url: `https://host-${index}.bigbatch.invalid/`,
    title: `Host ${index}`,
    status_code: 200,
  }));

  // 改造前 ingestBatch 全程同步，这个计时器一次都轮不上；切片后每让出一次就能跑一轮。
  let ticks = 0;
  let running = true;
  const tick = () => {
    if (running) {
      ticks++;
      setImmediate(tick);
    }
  };
  setImmediate(tick);

  const result = await ingestBatch({ source: 'big-batch', vendor: 'Big Batch Co', assets });
  running = false;

  assert.equal(result.total, 3000);
  assert.equal(result.inserted, 3000);
  assert.equal(result.skipped, 0);
  assert.equal(
    (db.prepare("SELECT COUNT(*) c FROM assets WHERE host LIKE '%.bigbatch.invalid'").get() as any)
      .c,
    3000,
  );
  // 批次级的厂商只建一次，不会被切片重复建出来
  assert.equal(
    (db.prepare("SELECT COUNT(*) c FROM vendors WHERE name='Big Batch Co'").get() as any).c,
    1,
  );
  assert.equal(
    (db.prepare('SELECT COUNT(*) c FROM assets WHERE vendor_id=? ').get(result.vendor_id) as any).c,
    3000,
  );
  // 核心不变式：切了片就必须让出过事件循环，没切片就不该让出（等价于改造前的单事务）
  assert.ok(result.slices >= 1, `slices=${result.slices}`);
  assert.equal(ticks > 0, result.slices > 1, `slices=${result.slices} ticks=${ticks}`);
});

// 并发推送必须排队，不能交错 —— tx() 用的是裸 BEGIN，SQLite 不支持嵌套事务，
// 两批交错到「A 的事务还开着、B 又 BEGIN」会直接抛 cannot start a transaction。
test('concurrent batches serialize instead of nesting transactions', async () => {
  const build = (tag: string) =>
    Array.from({ length: 800 }, (_, index) => ({
      url: `https://n${index}.${tag}.invalid/`,
      title: `${tag} ${index}`,
    }));

  const [a, b] = await Promise.all([
    ingestBatch({ source: 'concurrent-a', assets: build('conca') }),
    ingestBatch({ source: 'concurrent-b', assets: build('concb') }),
  ]);

  assert.equal(a.inserted, 800);
  assert.equal(b.inserted, 800);
  assert.equal(
    (db.prepare("SELECT COUNT(*) c FROM assets WHERE host LIKE '%.conca.invalid'").get() as any).c,
    800,
  );
  assert.equal(
    (db.prepare("SELECT COUNT(*) c FROM assets WHERE host LIKE '%.concb.invalid'").get() as any).c,
    800,
  );
});
