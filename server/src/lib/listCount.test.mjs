import assert from 'node:assert/strict';
import {test} from 'node:test';
import {canUseGlobalAssetCount} from './listCount.ts';
test('global counter accepts only unrestricted empty filters',()=>{
 assert.equal(canUseGlobalAssetCount('1=1 AND 1=1',[]),true);
 assert.equal(canUseGlobalAssetCount('1=1',[]),true);
 for(const [where,params] of [
  ['1=1 AND 0=1',[]],['1=1 AND a.vendor_id IN (?)',[1]],
  ['1=1 AND a.vendor_id=?',[2]],['1=1 AND a.type=?',['web']],
  ['1=1 AND a.risk=?',['high']],['1=1 OR 1=1',[]],
  ['(1=1) AND a.status_code=200',[]],['1=1',[1]],
 ])assert.equal(canUseGlobalAssetCount(where,params),false);
});
