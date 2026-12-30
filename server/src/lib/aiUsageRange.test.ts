import assert from 'node:assert/strict';
import test from 'node:test';
import { usageDay, usageMinute, usageRange } from './aiUsageRange';

test('Beijing midnight, independent of host timezone', () => {
  assert.equal(usageDay(new Date('2026-10-29T15:59:59Z')), '2026-10-29');
  assert.equal(usageDay(new Date('2026-10-29T16:00:00Z')), '2026-10-30');
  const r=usageRange('today',new Date('2026-10-29T16:00:00Z'));
  assert.equal(r.start,'2026-10-29T16:00:00.000Z');
  assert.equal(r.end,'2026-10-30T16:00:00.000Z');
});
test('yesterday crosses year boundary', () => {
  const r=usageRange('yesterday',new Date('2027-01-01T00:00:00Z'));
  assert.equal(r.startDay,'2026-12-31');assert.equal(r.endDay,'2027-01-01');
});
test('7/14/30 days include today', () => {
  for (const [preset,start] of [['7d','2026-10-24'],['14d','2026-10-17'],['30d','2026-10-01']] as const) {
    const r=usageRange(preset,new Date('2026-10-30T03:00:00Z'));
    assert.equal(r.startDay,start);assert.equal(r.endDay,'2026-10-31');
  }
});
test('current and previous calendar months cross year boundary', () => {
  const at=new Date('2027-01-15T03:00:00Z');
  assert.equal(usageRange('month',at).startDay,'2027-01-01');
  const previous=usageRange('last_month',at);
  assert.equal(previous.startDay,'2026-12-01');assert.equal(previous.endDay,'2027-01-01');
});
test('previous month handles leap February', () => {
  const r=usageRange('last_month',new Date('2028-03-01T03:00:00Z'));
  assert.equal(r.startDay,'2028-02-01');assert.equal(r.endDay,'2028-03-01');
});
test('rolling day starts at the minute, not yesterday midnight', () => {
  const at=new Date('2026-10-30T03:17:59.999Z');
  const r=usageRange('24h',at);
  assert.equal(r.start,'2026-10-29T03:17:00.000Z');
  assert.equal(r.end,at.toISOString());assert.equal(r.precision,'minute');
  assert.equal(usageMinute(at),'2026-10-30T03:17:00.000Z');
});
test('all time has no start and excludes future days', () => {
  const r=usageRange(undefined,new Date('2026-10-30T03:00:00Z'));
  assert.equal(r.preset,'all');assert.equal(r.start,null);assert.equal(r.startDay,null);
  assert.equal(r.endDay,'2026-10-31');
});
