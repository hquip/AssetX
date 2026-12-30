import assert from 'node:assert/strict';
import { test, after } from 'node:test';
import { AsyncLocalStorage } from 'node:async_hooks';
import { cached, expireCache, invalidateCache } from './queryCache.ts';

const originalNow=Date.now;
let tick=1_000_000;
Date.now=()=>tick;
after(()=>{Date.now=originalNow;invalidateCache();});
const turn=()=>new Promise(resolve=>setImmediate(resolve));

test('cold concurrent requests share a single computation',async()=>{
  invalidateCache();let calls=0;
  const compute=async()=>{calls++;await turn();return 7;};
  assert.deepEqual(await Promise.all(Array.from({length:40},()=>cached('library:page',Infinity,compute))),Array(40).fill(7));
  assert.equal(calls,1);
});
test('continuous ingestion serves the last success and throttles one background refresh',async()=>{
  invalidateCache();let calls=0;
  const compute=async()=>++calls;
  assert.equal(await cached('library:stats',Infinity,compute),1);
  for(let i=0;i<20;i++){
    tick+=100;expireCache('library:');
    assert.equal(await cached('library:stats',Infinity,compute),1);
  }
  assert.equal(calls,1);
  tick+=15_000;expireCache('library:');
  assert.deepEqual(await Promise.all(Array.from({length:40},()=>cached('library:stats',Infinity,compute))),Array(40).fill(1));
  await turn();await turn();
  assert.equal(calls,2);
  assert.equal(await cached('library:stats',Infinity,compute),2);
});
test('notifications during a cold read do not discard its singleflight',async()=>{
  invalidateCache();let finish;let calls=0;
  const compute=()=>{calls++;return new Promise(resolve=>{finish=resolve;});};
  const first=cached('library:slow',Infinity,compute);
  await turn();expireCache('library:');
  const second=cached('library:slow',Infinity,compute);
  finish(12);assert.deepEqual(await Promise.all([first,second]),[12,12]);
  assert.equal(calls,1);
});
test('explicit edits invalidate immediately and visibility keys remain separate',async()=>{
  invalidateCache();let a=0,b=0;
  const ca=()=>++a,cb=()=>++b;
  assert.equal(await cached('library:vendor:1',Infinity,ca),1);
  assert.equal(await cached('library:vendor:2',Infinity,cb),1);
  invalidateCache('library:vendor:1');
  assert.equal(await cached('library:vendor:1',Infinity,ca),2);
  assert.equal(await cached('library:vendor:2',Infinity,cb),1);
  expireCache('stats:');
  assert.equal(await cached('library:vendor:1',Infinity,ca),2);
});
test('failed refresh retains the successful snapshot and retries later',async()=>{
  invalidateCache();let calls=0;
  const compute=()=>{calls++;if(calls===2)throw new Error('temporary');return calls;};
  assert.equal(await cached('library:retry',Infinity,compute),1);
  tick+=20_000;expireCache('library:');
  assert.equal(await cached('library:retry',Infinity,compute),1);
  await turn();await turn();
  for(let i=0;i<20;i++)assert.equal(await cached('library:retry',Infinity,compute),1);
  assert.equal(calls,2);
  tick+=20_000;
  assert.equal(await cached('library:retry',Infinity,compute),1);
  await turn();await turn();
  assert.equal(await cached('library:retry',Infinity,compute),3);
});
test('background refresh does not inherit a released request transaction',async()=>{
  invalidateCache();const context=new AsyncLocalStorage();let seen='not-run';
  await cached('library:context',Infinity,()=>1);
  tick+=20_000;expireCache('library:');
  await context.run({released:true},async()=>{
    assert.equal(await cached('library:context',Infinity,()=>{seen=context.getStore();return 2;}),1);
  });
  await turn();await turn();
  assert.equal(seen,undefined);
});
