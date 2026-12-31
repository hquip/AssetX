import { db } from '../db';
import {
  checkSrcRankSource,
  getSrcRankSettings,
  initSrcRankWatch,
  sendDailySrcDigest,
  touchSrcRankHeartbeat,
} from '../lib/srcRank/store';

let stopped = false;
const abort = new AbortController();
const wait = (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms));
const stop = () => {
  stopped = true;
  abort.abort();
};
process.once('SIGTERM', stop);
process.once('SIGINT', stop);

async function runLoop() {
  await db.connectAsync();
  await initSrcRankWatch();
  console.log(JSON.stringify({ component: 'src-rank-watch', event: 'started' }));
  let lastHeartbeat = 0;

  while (!stopped) {
    try {
      const settings = await getSrcRankSettings();
      if (Date.now() - lastHeartbeat >= 15_000) {
        await touchSrcRankHeartbeat();
        lastHeartbeat = Date.now();
        try {
          const digestRes = await sendDailySrcDigest({ force: false });
          if (!digestRes.skipped) {
            console.log(
              JSON.stringify({
                component: 'src-rank-watch',
                event: 'daily_digest_sent',
                ...digestRes,
              }),
            );
          }
        } catch (err) {
          console.error(
            JSON.stringify({
              component: 'src-rank-watch',
              event: 'daily_digest_error',
              error: String((err as Error)?.message || err),
            }),
          );
        }
      }
      if (!settings.enabled) {
        await wait(5_000);
        continue;
      }

      const dueRows = (await db
        .prepare(
          `SELECT source_key FROM src_rank_sources
           WHERE enabled=1 AND next_check_at<=?
           ORDER BY next_check_at ASC, source_key ASC
           LIMIT 3`,
        )
        .all(Date.now())) as Array<{ source_key: string }>;

      if (dueRows.length === 0) {
        await wait(5_000);
        continue;
      }

      for (const row of dueRows) {
        if (stopped) break;
        try {
          const res = await checkSrcRankSource(row.source_key, {
            notify: true,
            signal: abort.signal,
          });
          console.log(
            JSON.stringify({
              component: 'src-rank-watch',
              event: 'checked',
              source: res.source_key,
              periods: res.periods,
              notified: res.notified,
            }),
          );
        } catch (err) {
          console.error(
            JSON.stringify({
              component: 'src-rank-watch',
              event: 'source_error',
              source: row.source_key,
              error: String((err as Error)?.message || err),
            }),
          );
        }
        if (!stopped) await wait(1_500);
      }
    } catch (err) {
      const msg = String((err as Error)?.message || err);
      console.error(JSON.stringify({ component: 'src-rank-watch', event: 'loop_error', error: msg }));
      await touchSrcRankHeartbeat(msg).catch(() => {});
      await wait(10_000);
    }
  }
}

try {
  await runLoop();
} finally {
  await db.close().catch(() => {});
}
