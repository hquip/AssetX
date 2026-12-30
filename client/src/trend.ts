export interface TrendDay { date: string; value: number | null }

// The endpoint reports observed dates, not zeroes for absent dates. Keep that
// distinction visible and use UTC, matching the backend's first_seen grouping.
export function dailyTrend(rows: { d: string; c: number }[], days: number, now = new Date()): TrendDay[] {
  const counts = new Map<string, number>();
  for (const row of rows) {
    if (/^\d{4}-\d{2}-\d{2}$/.test(row.d) && Number.isFinite(row.c) && row.c >= 0) counts.set(row.d, row.c);
  }
  const end = Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate());
  return Array.from({ length: days }, (_, i) => {
    const date = new Date(end - (days - i - 1) * 86_400_000).toISOString().slice(0, 10);
    return { date, value: counts.get(date) ?? null };
  });
}

export function trendSummary(points: TrendDay[]) {
  const available = points.filter((point) => point.value !== null);
  return { available: available.length, total: available.reduce((sum, point) => sum + point.value!, 0) };
}
