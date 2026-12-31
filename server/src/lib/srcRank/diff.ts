import type { RankEntry } from './types';

export interface DiffResult {
  baselineInitialized: boolean;
  events: Array<{
    userKey: string;
    displayName: string;
    oldRank: number | null;
    newRank: number;
    oldScore: number;
    newScore: number;
    deltaScore: number;
  }>;
}

/** Pure diff function: baseline-safe, incomplete-response-safe, only active score increases. */
export function computeRankDiff(
  prevRows: Array<{ user_key: string; display_name: string; rank: number; score: number }>,
  currEntries: RankEntry[],
  minDeltaNotify: number,
): DiffResult {
  if (prevRows.length === 0) {
    return { baselineInitialized: true, events: [] };
  }
  if (currEntries.length === 0 || (prevRows.length >= 10 && currEntries.length < prevRows.length * 0.5)) {
    throw new Error(`incomplete_rank_response:${currEntries.length}/${prevRows.length}`);
  }
  const prevMap = new Map(prevRows.map((r) => [r.user_key, r]));
  const threshold = Math.max(0.01, Number(minDeltaNotify) || 1);
  const events: DiffResult['events'] = [];
  for (const curr of currEntries) {
    const prev = prevMap.get(curr.userKey);
    const oldScore = prev ? Number(prev.score) : 0;
    const delta = Number((curr.score - oldScore).toFixed(2));
    if (delta >= threshold) {
      events.push({
        userKey: curr.userKey,
        displayName: curr.displayName,
        oldRank: prev ? Number(prev.rank) : null,
        newRank: curr.rank,
        oldScore,
        newScore: curr.score,
        deltaScore: delta,
      });
    }
  }
  events.sort((a, b) => b.deltaScore - a.deltaScore || a.newRank - b.newRank);
  return { baselineInitialized: false, events };
}
