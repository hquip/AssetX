export const USAGE_TIMEZONE = 'Asia/Shanghai';
export const USAGE_PRESETS = ['all','today','yesterday','24h','7d','14d','30d','month','last_month'] as const;
export type UsagePreset = typeof USAGE_PRESETS[number];
const DAY = 86_400_000;
const OFFSET = 8 * 60 * 60_000;
export function usageDay(at = new Date()): string {
  return new Date(at.getTime() + OFFSET).toISOString().slice(0, 10);
}
export function usageMinute(at: Date): string {
  return new Date(Math.floor(at.getTime() / 60_000) * 60_000).toISOString();
}
export function usageRange(preset: UsagePreset = 'all', at = new Date()) {
  const day = usageDay(at);
  const midnight = Date.parse(day + 'T00:00:00+08:00');
  let start: number | null = null;
  let end = midnight + DAY;
  if (preset === '24h') {
    start = Date.parse(usageMinute(at)) - DAY;
    end = at.getTime();
  } else if (preset === 'today') start = midnight;
  else if (preset === 'yesterday') { start = midnight - DAY; end = midnight; }
  else if (preset === '7d' || preset === '14d' || preset === '30d') {
    start = midnight - (Number(preset.slice(0, -1)) - 1) * DAY;
  } else if (preset === 'month' || preset === 'last_month') {
    const monthStart = Date.parse(day.slice(0, 7) + '-01T00:00:00+08:00');
    start = monthStart;
    if (preset === 'last_month') {
      end = monthStart;
      start = Date.parse(usageDay(new Date(monthStart - DAY)).slice(0, 7) + '-01T00:00:00+08:00');
    }
  }
  return {
    preset, start: start === null ? null : new Date(start).toISOString(),
    end: new Date(end).toISOString(),
    startDay: start === null ? null : usageDay(new Date(start)), endDay: usageDay(new Date(end)),
    precision: preset === '24h' ? 'minute' as const : 'day' as const,
  };
}
