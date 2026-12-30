import { describe, expect, it } from 'vitest';
import { dailyTrend, trendSummary } from './trend';

describe('overview trend uses returned statistics without inventing data', () => {
  it('distinguishes absent dates from explicitly reported zero', () => {
    const days = dailyTrend([{ d: '2026-09-29', c: 3 }, { d: '2026-09-30', c: 0 }], 3, new Date('2026-09-30T23:00:00Z'));
    expect(days).toEqual([{ date: '2026-09-28', value: null }, { date: '2026-09-29', value: 3 }, { date: '2026-09-30', value: 0 }]);
    expect(trendSummary(days)).toEqual({ available: 2, total: 3 });
  });
  it('uses UTC date boundaries and excludes old and future records', () => {
    const days = dailyTrend([{ d: '2026-09-20', c: 500 }, { d: '2026-09-30', c: 7 }, { d: '2026-10-01', c: 20 }], 7, new Date('2026-10-01T02:00:00+08:00'));
    expect(days[0].date).toBe('2026-09-24');
    expect(days[6]).toEqual({ date: '2026-09-30', value: 7 });
    expect(trendSummary(days)).toEqual({ available: 1, total: 7 });
  });
  it('does not turn invalid counts into observed dates', () => {
    const days = dailyTrend([{ d: 'bad', c: 5 }, { d: '2026-09-30', c: -2 }], 7, new Date('2026-09-30T00:00:00Z'));
    expect(trendSummary(days)).toEqual({ available: 0, total: 0 });
  });
});
