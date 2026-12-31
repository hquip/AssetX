import test from 'node:test';
import assert from 'node:assert/strict';
import { currentMonthlyPeriods, parseScore } from './adapters';
import { computeRankDiff } from './diff';
import {
  buildFeishuPayload,
  buildNotificationMarkdown,
  formatBoardPeriodLabel,
  matchesChannelFilter,
} from './notifier';
import type { SrcRankChannelRow } from './types';

test('currentMonthlyPeriods crosses year boundary cleanly in Beijing time', () => {
  // 2027-01-01 00:30 CST = 2026-12-31 16:30 UTC
  const periods = currentMonthlyPeriods(1, new Date('2026-12-31T16:30:00Z'));
  assert.deepEqual(periods, ['2027-01', '2026-12']);
});

test('parseScore handles comma-formatted numbers', () => {
  assert.equal(parseScore('7,722'), 7722);
  assert.equal(parseScore('10000'), 10000);
  assert.equal(parseScore(2402), 2402);
});

test('computeRankDiff stays silent on first baseline and ignores passive rank drops', () => {
  const first = computeRankDiff(
    [],
    [
      { userKey: 'u1', displayName: 'Alice', rank: 1, score: 5000 },
      { userKey: 'u2', displayName: 'Secx', rank: 17, score: 2402 },
    ],
    1,
  );
  assert.equal(first.baselineInitialized, true);
  assert.equal(first.events.length, 0);

  const second = computeRankDiff(
    [
      { user_key: 'u1', display_name: 'Alice', rank: 1, score: 5000 },
      { user_key: 'u2', display_name: 'Secx', rank: 17, score: 2402 },
      { user_key: 'u3', display_name: 'Bob', rank: 11, score: 3000 },
    ],
    [
      { userKey: 'u1', displayName: 'Alice', rank: 1, score: 5000 },
      { userKey: 'u2', displayName: 'Secx', rank: 11, score: 3402 },
      { userKey: 'u3', displayName: 'Bob', rank: 12, score: 3000 }, // passive drop, delta=0
      { userKey: 'u4', displayName: 'Zhou_Hao_PolyU', rank: 4, score: 2500 }, // new entry
    ],
    1,
  );
  assert.equal(second.baselineInitialized, false);
  assert.equal(second.events.length, 2);
  assert.equal(second.events[0].displayName, 'Zhou_Hao_PolyU');
  assert.equal(second.events[0].deltaScore, 2500);
  assert.equal(second.events[1].displayName, 'Secx');
  assert.equal(second.events[1].oldRank, 17);
  assert.equal(second.events[1].newRank, 11);
  assert.equal(second.events[1].deltaScore, 1000);
});

test('computeRankDiff rejects suspiciously truncated pages', () => {
  const prev = Array.from({ length: 20 }, (_, i) => ({
    user_key: `u${i}`,
    display_name: `User${i}`,
    rank: i + 1,
    score: 1000 - i * 10,
  }));
  assert.throws(
    () => computeRankDiff(prev, [{ userKey: 'u0', displayName: 'User0', rank: 1, score: 1000 }], 1),
    /incomplete_rank_response/,
  );
});

test('buildFeishuPayload formats card matching screenshot and signs when secret provided', () => {
  const md = buildNotificationMarkdown(
    '字节',
    '2026-11',
    [{ display_name: 'Secx', old_rank: 17, new_rank: 11, old_score: 2402, new_score: 3402, delta_score: 1000 }],
    '2026-12-30T13:17:32Z',
  );
  assert.equal(
    md,
    '2026-12-30 21:17:32\n**字节 2026年11月**\n- Secx 名次17→11 2402→3402 (+1000)',
  );
  assert.equal(formatBoardPeriodLabel('total'), '总榜');
  const card = buildFeishuPayload(md, 'my-secret', 1798687000_000) as any;
  assert.equal(card.msg_type, 'interactive');
  assert.equal(card.card.header.template, 'red');
  assert.ok(typeof card.sign === 'string' && card.sign.length > 20);

  const ch: SrcRankChannelRow = {
    id: 1,
    name: 'feishu',
    channel_type: 'feishu',
    webhook_url: 'https://open.feishu.cn/open-apis/bot/v2/hook/test',
    secret: '',
    enabled: true,
    filter: { source_keys: ['xiaomi', 'bytedance'], min_delta: 500 },
    last_sent_at: null,
    last_error: '',
    created_at: '',
    updated_at: '',
  };
  assert.equal(matchesChannelFilter(ch, 'bytedance', { display_name: 'Secx', delta_score: 1000 }), true);
  assert.equal(matchesChannelFilter(ch, 'bytedance', { display_name: 'Secx', delta_score: 100 }), false);
  assert.equal(matchesChannelFilter(ch, 'jd', { display_name: 'Secx', delta_score: 2000 }), false);
});
