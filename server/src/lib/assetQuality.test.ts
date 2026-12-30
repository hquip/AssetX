import test from 'node:test';
import assert from 'node:assert/strict';
import { assetNoiseReason, staticResourceKey } from './assetQuality';
const hash='a'.repeat(64);
test('HTML masquerading as a static resource is noise, including query strings',()=>{
  assert.equal(assetNoiseReason({url:'https://owned.test/app.js?v=1',status_code:200,extra:{content_type:'text/html; charset=utf-8'}}),'html_static_response');
  assert.equal(assetNoiseReason({url:'https://owned.test/css/css/css/css/app.css',status_code:200}),'recursive_path');
});
test('preserve real scripts, sourcemaps, roots, protected responses and evidence',()=>{
  for(const asset of [
    {url:'https://owned.test/app.js',status_code:200,extra:{content_type:'application/javascript'}},
    {url:'https://owned.test/app.js.map',status_code:200,extra:{content_type:'text/html'}},
    {url:'https://owned.test/',status_code:200,extra:{content_type:'text/html'}},
    {url:'https://owned.test/js/js/js/js/admin.js',status_code:403},
    {url:'https://owned.test/js/js/js/js/admin.js',risk:'high'},
    {url:'https://owned.test/app.js',status_code:200,extra:{content_type:'text/html',credential_count:1}},
  ]) assert.equal(assetNoiseReason(asset),'');
});
test('equal verified static bytes merge query variants within one owner/source',()=>{
  const asset={url:'https://owned.test/app.js?t=1',status_code:200,extra:{content_type:'application/javascript',content_hash:hash}};
  const key=staticResourceKey(asset,1,'ghost');
  assert.ok(key);
  assert.equal(staticResourceKey({...asset,url:'https://owned.test/app.js?t=2'},1,'ghost'),key);
  assert.notEqual(staticResourceKey({...asset,extra:{...asset.extra,content_hash:'b'.repeat(64)}},1,'ghost'),key);
  assert.notEqual(staticResourceKey(asset,2,'ghost'),key);
  assert.notEqual(staticResourceKey(asset,1,'other'),key);
  assert.equal(staticResourceKey({...asset,extra:{content_type:'application/javascript'}},1,'ghost'),null);
  assert.equal(staticResourceKey({...asset,url:'https://owned.test/api/users?t=1'},1,'ghost'),null);
  assert.equal(staticResourceKey({...asset,url:'https://owned.test/app.js.map'},1,'ghost'),null);
});
