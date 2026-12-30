import assert from 'node:assert/strict';
import test from 'node:test';
import { normalizeAsset } from './normalize';
import { buildWhere } from './search';
import { toCsv } from './csv';

test('dedup identity ignores mutable observation fields', () => {
  const first = normalizeAsset({
    url: 'HTTPS://A.Example.com:443',
    title: 'Old',
    org: 'Old org',
    source: 'scan',
  });
  const next = normalizeAsset({
    url: 'https://a.example.com/',
    title: 'New',
    org: 'New org',
    source: 'scan',
  });
  assert.equal(first.url, 'https://a.example.com/');
  assert.equal(first.dedup_key, next.dedup_key);
  assert.equal(first.dedup_key, normalizeAsset({ ...next.raw, source: 'other' }).dedup_key);
  assert.equal(
    normalizeAsset({ type: 'cert', source: 'ct-a', cert: { serial: '01', issuer: 'CA' } })
      .dedup_key,
    normalizeAsset({ type: 'cert', source: 'ct-b', cert: { issuer: 'CA', serial: '01' } })
      .dedup_key,
  );
  assert.equal(
    normalizeAsset({ type: 'other', source: 'probe-a', raw: { opaque_id: 'item-1' }, title: 'old' })
      .dedup_key,
    normalizeAsset({ type: 'other', source: 'probe-b', raw: { opaque_id: 'item-1' }, title: 'new' })
      .dedup_key,
  );
});

test('IPv6 host and port are normalized without truncation', () => {
  const asset = normalizeAsset({ host: '[2001:db8::1]:443' });
  assert.equal(asset.host, '2001:db8::1');
  assert.equal(asset.ip, '2001:db8::1');
  assert.equal(asset.port, 443);
  assert.equal(asset.type, 'web');
});

test('invalid numeric observations are discarded', () => {
  const asset = normalizeAsset({
    host: 'a.example.com',
    port: -1,
    status_code: 999,
    body_size: -10,
  });
  assert.equal(asset.port, null);
  assert.equal(asset.status_code, null);
  assert.equal(asset.body_size, null);
});

test('search parser preserves OR groups and escapes LIKE wildcards', () => {
  const query = buildWhere('host:a OR title:"b_c%"');
  assert.match(query.where, / OR /);
  assert.deepEqual(query.params, ['%a%', '%b\\_c\\%%']);
  assert.throws(() => buildWhere('port:not-a-number'), /must be a number/);
});

test('CSV export neutralizes spreadsheet formulas', () => {
  assert.equal(toCsv([{ title: '=1+1' }], ['title']), "title\n'=1+1");
});
