import assert from 'node:assert/strict';
import fs from 'node:fs';
import test from 'node:test';
import { extractCloudCredentials } from './cloudCredentials';
const cases=JSON.parse(fs.readFileSync(new URL('./cloudCredentials.cases.json',import.meta.url),'utf8'));
for(const item of cases){
  test('cloud literal: '+item.name,()=>assert.deepEqual(extractCloudCredentials(item.body).map(row=>row.kind).sort(),[...item.kinds].sort()));
}
