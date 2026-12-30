import assert from 'node:assert/strict';
import {test} from 'node:test';
import {javascriptNoiseReason,javascriptContentKey} from './javascriptQuality';
import {extractJavascript} from './intelligence';
import {normalizeAsset} from './normalize';

test('content evidence wins over a .js suffix without confusing parent HTML with child scripts',()=>{
  const address='https://a.test/app.js';
  assert.equal(javascriptNoiseReason({url:address,status_code:200,extra:{content_type:'text/html'}},address,{}),'html_response');
  assert.equal(javascriptNoiseReason({url:'https://a.test/',status_code:404,extra:{content_type:'text/html'}},address,{}),'');
  assert.equal(javascriptNoiseReason({url:address,status_code:404},address,{}),'fetch_failed');
  assert.equal(javascriptNoiseReason({url:address,status_code:200},address,{content_type:'text/plain'}),'');
  assert.equal(javascriptNoiseReason({url:address,status_code:503,extra:{historical:true}},address,{content_type:'application/javascript'}),'');
  assert.equal(javascriptNoiseReason({},'https://a.test/js/styles/js/js/styles/styles/js/styles/app.js',{}),'recursive_path');
  assert.equal(javascriptNoiseReason({},'https://a.test/a/b/c/d/e/f/g/h/i/j/app.js',{}),'');
});

test('public libraries are classified while credential evidence remains visible',()=>{
  const address='https://cdnjs.cloudflare.com/ajax/libs/jquery/3.7.1/jquery.min.js';
  assert.equal(javascriptNoiseReason({source:'ghost'},address,{}),'third_party_library');
  assert.equal(javascriptNoiseReason({source:'ghost'},address,{credential_count:1}),'');
  assert.equal(javascriptNoiseReason({source:'ghost'},'https://a.test/jquery.min.js',{}),'generic_library');
  assert.equal(javascriptNoiseReason({source:'ghost'},'https://a.test/vendor-app.js',{}),'');
});

test('duplicate content stays inside the same SRC, origin, source and relative directory',()=>{
  const hash='a'.repeat(64),key=javascriptContentKey(1,'ghost','https://a.test/v1/main.js',hash);
  assert.equal(key,javascriptContentKey(1,'ghost','https://a.test/v1/chunk.js?cache=1',hash));
  for(const other of [javascriptContentKey(2,'ghost','https://a.test/v1/main.js',hash),javascriptContentKey(1,'ghost','https://a.test/v2/main.js',hash),javascriptContentKey(1,'ghost','http://a.test/v1/main.js',hash),javascriptContentKey(1,'other','https://a.test/v1/main.js',hash)])assert.notEqual(key,other);
  assert.equal(javascriptContentKey(1,'ghost','https://a.test/main.js','0'.repeat(64)),null);
  assert.equal(javascriptContentKey(null,'ghost','https://a.test/main.js',hash),null);
});

test('extractor keeps invalid observations with noise reasons and removes filename-only priority',()=>{
  const fake=normalizeAsset({url:'https://a.test/app.js',status_code:200,extra:{content_type:'text/html',js_files:[{url:'https://a.test/app.js',important:true}]}},'ghost');
  const items=extractJavascript(fake);assert.equal(items.length,1);assert.equal(items[0].noise_reason,'html_response');assert.equal(items[0].is_key,false);
  const linked=extractJavascript(normalizeAsset({url:'https://a.test/',extra:{js_files:[{url:'https://a.test/app.js'}]}},'ghost'));
  assert.equal(linked[0].is_key,false);assert.ok(linked[0].key_score<30);
});
