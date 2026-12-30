import test from 'node:test';
import assert from 'node:assert/strict';
import { decorateTaskHealth } from './taskHealth';
test('stalled task reports honest state without overwriting collector status',()=>{
  const task={id:1,status:'running',effective_status:'stalled',progress:100,last_progress_at:'2026-11-01T00:00:00Z'};
  const result=decorateTaskHealth(task);
  assert.equal(result.status,'stalled');assert.equal(result.reported_status,'running');assert.equal(task.status,'running');
  assert.equal(decorateTaskHealth({...task,status:'done',effective_status:'done'}).status,'done');
});
