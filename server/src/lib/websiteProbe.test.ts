import assert from 'node:assert/strict';
import test,{mock} from 'node:test';
import dns from 'node:dns/promises';
import http from 'node:http';
import { EventEmitter } from 'node:events';
import { scopeDomain } from './scopeDomain';
import { normalizeAsset } from './normalize';
import { normalizeWebsiteContent,publicAddress,snapshotFromResponse,websiteDifferences,websiteOrigin,probeWebsite } from './websiteProbe';
import { WebsiteCheckPool } from './websitePool';

test('scope validation rejects the screenshot fragments while preserving DNS and IDN names',()=>{
  for(const value of ['where','https','92','107','111','g.setuservars=function(v','v','if(v)g(l','s)','b','p&gt','-&lt','127.0.0.1','2001:4860:4860::8888','a..com','-a.com','a-.com','a.123'])assert.equal(scopeDomain(value),null,value);
  assert.equal(scopeDomain('*.Example.COM.'),'example.com');
  assert.equal(scopeDomain('例子.中国'),'xn--fsqu00a.xn--fiqs8s');
  assert.equal(scopeDomain('xn--fsqu00a.xn--fiqs8s'),'xn--fsqu00a.xn--fiqs8s');
  assert.equal(scopeDomain('1password.com'),'1password.com');
  assert.equal(scopeDomain('a'.repeat(64)+'.com'),null);
});
test('collected fragments retain raw evidence but cannot create a scope',()=>{
  for(const value of ['where','92','g.setuservars=function(v','p&gt']){
    const asset=normalizeAsset({host:value,domain:value,source:'ghost'});
    assert.equal(asset.domain,null,value);assert.equal(asset.raw.domain,value);
  }
  assert.equal(normalizeAsset({host:'api.example.com.cn'}).domain,'example.com.cn');
});
test('site inventory deduplicates paths while preserving protocol and port',()=>{
  assert.equal(websiteOrigin('https://Example.com:443/a?q=1#abc'),'https://example.com/');
  assert.equal(websiteOrigin('https://example.com./a'),'https://example.com/');
  assert.equal(websiteOrigin('https://example.com:8443/a'),'https://example.com:8443/');
  assert.equal(websiteOrigin('http://example.com/a'),'http://example.com/');
  for(const value of ['https://user:password@example.com/a','http://where/','http://foo.bar=function(v/','javascript:alert(1)','http://92/','http://127.0.0.1/','http://[::1]/','https://web.archive.org/web/2020/https://example.com/'])assert.equal(websiteOrigin(value),null,value);
});
test('private, metadata and mapped addresses cannot be probed',async()=>{
  for(const address of ['127.0.0.1','10.1.1.1','169.254.169.254','172.16.4.5','192.168.0.1','100.64.0.1','224.1.1.1','::1','::ffff:127.0.0.1','fc00::1','fe80::1','2001:db8::1'])assert.equal(publicAddress(address),false,address);
  for(const address of ['8.8.8.8','1.1.1.1','192.2.1.1','203.0.114.1','2606:4700:4700::1111'])assert.equal(publicAddress(address),true,address);
  await assert.rejects(probeWebsite('http://127.0.0.1/'),/target_not_public/);
});
const response=(body:string,headers:Record<string,string>={},status=200,truncated=false)=>snapshotFromResponse('https://example.com/',status,{'content-type':'text/html; charset=utf-8',server:'nginx',...headers},Buffer.from(body),truncated,'1.1.1.1');
test('first compare detects real text, status, title, server and script changes',()=>{
  const previous=response('<title>Old</title><h1>Price 100</h1><script src="/app.aaa.js"></script>');
  const current=response('<title>New</title><h1>Price 101</h1><script src="/app.bbb.js"></script>',{server:'caddy'},503);
  assert.deepEqual(websiteDifferences(previous,current).map(change=>change.field).sort(),['content_hash','scripts','server','status_code','title']);
  assert.equal(websiteDifferences(previous,previous).length,0);
});
test('normalization ignores common generated timestamps and request nonces',()=>{
  const before='<meta name="csrf-token" content="abc123456789"><input value="abcdefgh123456" name="_token"><p>Generated 2026-10-28T12:00:01Z</p><script nonce="aabbccddeeff112233">server_time=1790000000000</script>';
  const after='<meta name="csrf-token" content="def123456789"><input value="ijklmno1234567" name="_token"><p>Generated 2026-10-28T12:00:02Z</p><script nonce="ffeeddccbbaa223344">server_time=1790000001000</script>';
  assert.equal(normalizeWebsiteContent(before),normalizeWebsiteContent(after));
  assert.equal(websiteDifferences(response(before),response(after)).length,0);
  assert.notEqual(response(before).raw_hash,response(after).raw_hash);
  assert.notEqual(normalizeWebsiteContent('<p>Version 1.2.3</p>'),normalizeWebsiteContent('<p>Version 1.2.4</p>'));
  assert.notEqual(normalizeWebsiteContent('<p>2026-10-28</p>'),normalizeWebsiteContent('<p>2026-10-29</p>'));
});
test('redirects are retained as evidence without requesting the destination',()=>{
  const item=response('',{location:'https://other.example/new'},302);
  assert.equal(item.redirect,'https://other.example/new');assert.equal(item.status_code,302);
  assert.equal(websiteDifferences(item,response('',{location:'/login'},302))[0].field,'redirect');
});
test('truncated and encoded bodies are not treated as complete content changes',()=>{
  const prior=response('before'),next=response('after',{},200,true);
  assert.equal(websiteDifferences(prior,next).some(c=>c.field==='content_hash'),false);
  assert.equal(response('compressed',{'content-encoding':'gzip'}).content_hash,null);
  const utf=response('<title>快手</title>');assert.equal(utf.title,'快手');
});
test('a slow site does not hold back the next available concurrency slot',async()=>{
  let finishSlow,finishFast;const events:string[]=[],errors:unknown[]=[];
  const slow=new Promise<void>(resolve=>{finishSlow=resolve;}),fast=new Promise<void>(resolve=>{finishFast=resolve;});
  const pool=new WebsiteCheckPool(error=>errors.push(error));
  pool.run(async()=>{await slow;events.push('slow');});
  pool.run(async()=>{await fast;events.push('fast');});
  assert.equal(pool.size,2);finishFast!();await pool.wait();assert.equal(pool.size,1);
  pool.run(async()=>{events.push('third');});await pool.wait();
  assert.deepEqual(events,['fast','third']);assert.equal(pool.size,1);
  finishSlow!();await pool.drain();assert.equal(pool.size,0);
  pool.run(async()=>{throw new Error('one-site-error');});await pool.drain();
  assert.equal(pool.size,0);assert.equal(errors.length,1);
});
test('an immediate connection failure rejects one probe without an unhandled socket event',async()=>{
  const lookup=mock.method(dns,'lookup',async()=>[{address:'2001:4860:ffff::1234',family:6}]);
  try {
    await assert.rejects(probeWebsite('http://unreachable-probe.example/'),error=>
      ['ENETUNREACH','EHOSTUNREACH','ECONNREFUSED','EADDRNOTAVAIL'].includes((error as NodeJS.ErrnoException).code||'')||(error as Error).message==='request_timeout');
    assert.equal(websiteOrigin('https://example.com/a'),'https://example.com/');
  } finally {lookup.mock.restore();}
});

test('deadline settles even when destroying a request emits no error',async(t)=>{
  let destroyed=false,outcome='pending';
  const request=Object.assign(new EventEmitter(),{end(){return this;},destroy(){destroyed=true;return this;}});
  t.mock.method(http,'request',()=>request as any);
  t.mock.timers.enable({apis:['setTimeout']});
  const done=probeWebsite('http://1.1.1.1/').then(()=>{outcome='success';},error=>{outcome=error.message;});
  t.mock.timers.tick(10000);await new Promise(resolve=>setImmediate(resolve));
  assert.equal(destroyed,true);assert.equal(outcome,'request_timeout');await done;
});

test('abort settles even if a destroyed request never emits a terminal event',async(t)=>{
  let outcome='pending';const controller=new AbortController();
  const request=Object.assign(new EventEmitter(),{end(){return this;},destroy(){return this;}});
  t.mock.method(http,'request',()=>request as any);
  const done=probeWebsite('http://1.1.1.1/',controller.signal).then(()=>{outcome='success';},error=>{outcome=error.message;});
  controller.abort();await new Promise(resolve=>setImmediate(resolve));
  assert.equal(outcome,'monitor_stopped');await done;
});
