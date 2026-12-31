import test from 'node:test';
import assert from 'node:assert/strict';
import { currentMonthlyPeriods, parseScore } from './adapters';
import { computeRankDiff } from './diff';
import {
  buildDailyDigestStats,
  buildDingTalkDailyDigestPayload,
  buildDingTalkPayload,
  buildFeishuPayload,
  buildNotificationMarkdown,
  formatBoardPeriodLabel,
  matchesChannelFilter,
} from './notifier';
import {
  assertSafePublicUrl,
  parseCustomHtmlTablePayload,
  parseCustomJsonPayload,
  renderTemplate,
} from './customAdapter';
import type { SrcRankChannelRow } from './types';

test('customAdapter renders period templates, parses JSON/HTML, and blocks private URLs', () => {
  assert.equal(
    renderTemplate('https://src.example.com/rank?y={year}&m={month}&mm={month2}&end={year}-{month2}-{lastDay}', '2026-02'),
    'https://src.example.com/rank?y=2026&m=2&mm=02&end=2026-02-28',
  );
  assert.throws(() => assertSafePublicUrl('http://127.0.0.1:3100/api/health'), /不允许指向本机或内网/);
  assert.throws(() => assertSafePublicUrl('http://169.254.169.254/latest'), /不允许指向本机或内网/);

  const jsonEntries = parseCustomJsonPayload(
    'demo',
    JSON.stringify({
      data: {
        list: [
          { uid: 101, nick: 'Secx', pts: '3,402', pos: 11, team: { name: 'RedTeam' } },
          { uid: 102, nick: 'Alice', pts: 1500, pos: 12 },
        ],
      },
    }),
    {
      parser: 'json',
      url_template: 'https://src.example.com/api',
      items_path: 'data.list',
      id_field: 'uid',
      name_field: 'nick',
      score_field: 'pts',
      rank_field: 'pos',
      team_field: 'team.name',
    },
  );
  assert.equal(jsonEntries.length, 2);
  assert.equal(jsonEntries[0].userKey, 'demo:101');
  assert.equal(jsonEntries[0].score, 3402);
  assert.equal(jsonEntries[0].teamName, 'RedTeam');

  const htmlEntries = parseCustomHtmlTablePayload(
    'demo_html',
    '<table><tr><th>排名</th><th>昵称</th><th>团队</th><th>积分</th></tr><tr><td>1</td><td>Zhou</td><td>PolyU</td><td>10,000</td></tr></table>',
    {
      parser: 'html_table',
      url_template: 'https://src.example.com/rank',
      rank_col: 1,
      name_col: 2,
      team_col: 3,
      score_col: 4,
    },
  );
  assert.equal(htmlEntries.length, 1);
  assert.equal(htmlEntries[0].displayName, 'Zhou');
  assert.equal(htmlEntries[0].score, 10000);
  assert.equal(htmlEntries[0].teamName, 'PolyU');
});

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
  assert.equal(formatBoardPeriodLabel('2026-Q4'), '2026年Q4');
  const card = buildFeishuPayload(md, 'my-secret', 1798687000_000) as any;
  assert.equal(card.msg_type, 'interactive');
  assert.equal(card.card.header.template, 'red');
  assert.ok(typeof card.sign === 'string' && card.sign.length > 20);

  const dtCard = buildDingTalkPayload(
    '小米',
    '2026-11',
    [{ display_name: 'Zhou_Hao_PolyU', old_rank: 4, new_rank: 1, old_score: 2500, new_score: 10000, delta_score: 7500 }],
    '2026-12-31T01:59:31Z',
    { siteUrl: 'https://sec.xiaomi.com/hero', region: 'domestic' },
  ) as any;
  assert.equal(dtCard.msgtype, 'actionCard');
  assert.equal(dtCard.actionCard.singleTitle, '查看官方榜单 →');
  assert.match(dtCard.actionCard.text, /🥇 \*\*Zhou_Hao_PolyU\*\*/);
  assert.match(dtCard.actionCard.text, /\+7,500/);
  assert.match(dtCard.actionCard.text, /↑3/);

  const ch: SrcRankChannelRow = {
    id: 1,
    name: 'feishu',
    channel_type: 'feishu',
    webhook_url: 'https://open.feishu.cn/open-apis/bot/v2/hook/test',
    secret: '',
    enabled: true,
    filter: { region: 'domestic', source_keys: ['xiaomi', 'bytedance'], min_delta: 500, max_rank: 15 },
    last_sent_at: null,
    last_error: '',
    created_at: '',
    updated_at: '',
  };
  assert.equal(matchesChannelFilter(ch, 'bytedance', { display_name: 'Secx', delta_score: 1000, new_rank: 11, region: 'domestic' }), true);
  assert.equal(matchesChannelFilter(ch, 'bytedance', { display_name: 'Secx', delta_score: 1000, new_rank: 11, region: 'foreign' }), false);
  assert.equal(matchesChannelFilter(ch, 'bytedance', { display_name: 'Secx', delta_score: 1000, new_rank: 20, region: 'domestic' }), false);
  assert.equal(matchesChannelFilter(ch, 'bytedance', { display_name: 'Secx', delta_score: 100, new_rank: 11, region: 'domestic' }), false);
  assert.equal(matchesChannelFilter(ch, 'jd', { display_name: 'Secx', delta_score: 2000, new_rank: 5, region: 'domestic' }), false);
});

test('computeRankDiff enforces maxRankNotify scope and cutoff tied-score guard', () => {
  const prev = Array.from({ length: 25 }, (_, i) => ({
    user_key: `u${i + 1}`,
    display_name: `User${i + 1}`,
    rank: i + 1,
    score: 1000 - i * 30, // min score = 280 at rank 25
  }));
  const curr = prev.map((r) => ({
    userKey: r.user_key,
    displayName: r.display_name,
    rank: r.rank,
    score: r.score,
  }));
  // Case 1: rank 25 jumps into rank 6 (+2000) -> MUST be reported even when maxRankNotify=10
  curr[24] = { userKey: 'u25', displayName: 'User25', rank: 6, score: 2280 };
  // Case 2: rank 20 jumps to rank 15 (+500) -> outside top 10, MUST be filtered out
  curr[19] = { userKey: 'u20', displayName: 'User20', rank: 15, score: 930 };
  // Case 3: tied-score pagination boundary oscillation (new user with score <= 280 at rank 25) -> MUST be suppressed even with maxRankNotify=0
  curr.push({ userKey: 'u26', displayName: 'TiedJitter', rank: 25, score: 280 });

  const top10 = computeRankDiff(prev, curr, 1, 10);
  assert.equal(top10.events.length, 1);
  assert.equal(top10.events[0].displayName, 'User25');
  assert.equal(top10.events[0].oldRank, 25);
  assert.equal(top10.events[0].newRank, 6);
  assert.equal(top10.events[0].deltaScore, 2000);

  const all = computeRankDiff(prev, curr, 1, 0);
  assert.equal(all.events.length, 2); // User25 & User20; TiedJitter suppressed!
  assert.ok(!all.events.some((e) => e.displayName === 'TiedJitter'));
});

test('buildDailyDigestStats aggregates sources and formats DingTalk daily digest card', () => {
  const digest = buildDailyDigestStats(
    '2026-12-31',
    [
      {
        id: 1,
        source_key: 'xiaomi',
        source_name: '小米',
        region: 'domestic',
        board_period: '2026-12',
        user_key: 'mi:1',
        display_name: 'Aling',
        old_rank: 2,
        new_rank: 2,
        old_score: 5000,
        new_score: 8000,
        delta_score: 3000,
        detected_at: '2026-12-31T05:48:00Z',
        notified_at: null,
      },
      {
        id: 2,
        source_key: 'xiaomi',
        source_name: '小米',
        region: 'domestic',
        board_period: '2026-12',
        user_key: 'mi:1',
        display_name: 'Aling',
        old_rank: 2,
        new_rank: 2,
        old_score: 8000,
        new_score: 9200,
        delta_score: 1200,
        detected_at: '2026-12-31T05:50:00Z',
        notified_at: null,
      },
      {
        id: 3,
        source_key: 'hackerone_quarter',
        source_name: 'HackerOne 季度榜',
        region: 'foreign',
        board_period: '2026-Q4',
        user_key: 'h1:1',
        display_name: 'godiego',
        old_rank: 2,
        new_rank: 1,
        old_score: 16000,
        new_score: 17605,
        delta_score: 1605,
        detected_at: '2026-12-31T06:10:00Z',
        notified_at: null,
      },
    ],
    '2026-12-31T14:00:00Z',
  );
  assert.equal(digest.totalEvents, 3);
  assert.equal(digest.domesticEvents, 2);
  assert.equal(digest.foreignEvents, 1);
  assert.equal(digest.activeSourcesCount, 2);
  assert.equal(digest.totalDeltaScore, 5805);
  assert.equal(digest.topSources[0].sourceKey, 'xiaomi');
  assert.equal(digest.topSources[0].uniqueUsers, 1);
  assert.equal(digest.topEvents[0].deltaScore, 3000);

  const card = buildDingTalkDailyDigestPayload(digest) as any;
  assert.equal(card.msgtype, 'actionCard');
  assert.match(card.actionCard.title, /SRC每日榜单日报/);
  assert.match(card.actionCard.text, /5,805/);
  assert.match(card.actionCard.text, /Aling/);
});
