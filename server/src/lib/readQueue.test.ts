import test from 'node:test';
import assert from 'node:assert/strict';
import {ReadQueue} from './readQueue';
import {cursorContext,encodeAssetCursor,decodeAssetCursor,cursorBranches} from './assetCursor';

test('forty readers wait for two execution slots without occupying pool connections',async()=>{
  const queue=new ReadQueue();let active=0,peak=0;
  const result=await Promise.all(Array.from({length:40},(_,id)=>queue.run(async()=>{
    active++;peak=Math.max(peak,active);await new Promise<void>(resolve=>setImmediate(resolve));active--;return id;
  })));
  assert.equal(peak,2);assert.deepEqual(result,Array.from({length:40},(_,id)=>id));
});
test('a rejected reader releases its slot; overload is bounded and retryable',async()=>{
  const queue=new ReadQueue(1,2);let release!:()=>void;
  const first=queue.run(()=>new Promise<void>(resolve=>{release=resolve;}));
  const failed=queue.run(async()=>{throw new Error('one-request');});
  await assert.rejects(queue.run(async()=>1),(error:any)=>error.statusCode===503);
  release();await first;await assert.rejects(failed,/one-request/);
  assert.equal(await queue.run(async()=>7),7);
});
test('cursors are authenticated, scoped, finite-lived and independent of database row existence',()=>{
  const context=cursorContext(['user-a','allowed-vendor']);
  const state={v:1 as const,context,value:'2026-10-30T00:00:00Z',id:123,page:2,expires:Date.now()+60000};
  const token=encodeAssetCursor(state);assert.deepEqual(decodeAssetCursor(token,context),state);
  assert.throws(()=>decodeAssetCursor(token,context+'x'),/游标/);
  assert.throws(()=>decodeAssetCursor(token.slice(0,-3)+'xxx',context),/游标/);
  assert.throws(()=>decodeAssetCursor(token,context,state.expires+1),/游标/);
  assert.throws(()=>decodeAssetCursor(encodeAssetCursor({...state,id:1e308}),context),/游标/);
  assert.equal(cursorBranches('a.last_seen','DESC',state.value,123).length,2);
});
