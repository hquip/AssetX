import { parse, stringify } from 'yaml';

export const BDZIYI_MODES = ['bdziyi_fofa', 'bdziyi_ze', 'bdziyi_icp'] as const;
export type BDZiyiMode = typeof BDZIYI_MODES[number];
export interface GhostConfig {
  runner: { enabled_sources: string[]; [key: string]: unknown };
  sources_yaml: string;
  extra_yaml: string;
  engines?: Record<string, unknown>;
}

function object(value: unknown): Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
    ? value as Record<string, unknown> : {};
}

function sourcesOf(config: GhostConfig): Record<string, unknown> {
  const value: unknown = parse(config.sources_yaml || '{}', { maxAliasCount: 100 });
  if (value !== null && (typeof value !== 'object' || Array.isArray(value))) throw new Error('数据源配置格式错误');
  return object(value);
}

export function bdziyiConfigState(config: GhostConfig) {
  const sources = sourcesOf(config);
  const shared = object(sources.bdziyi);
  return BDZIYI_MODES.map((name) => {
    const source = object(sources[name]);
    const cookies = object(source.cookies);
    const icpEnabled = source.enabled === true || ['true', '1', 'yes'].includes(String(source.enabled));
    return {
      name,
      configured: Boolean(Object.hasOwn(shared, 'cookie') ? shared.cookie : source.cookie || cookies.bdziyi),
      enabled: config.runner.enabled_sources.includes(name) && (name !== 'bdziyi_icp' || icpEnabled),
    };
  });
}

// Use the existing Ghost config API: untouched masked credentials are restored
// by Ghost, so this works on the running binary without restarting a scan.
export function bdziyiConfigPayload(config: GhostConfig, input: string, clear: boolean, enabled?: BDZiyiMode[]) {
  const cookie = input.trim().replace(/^cookie:\s*/i, '').trim();
  if (cookie === '__GHOST_SECRET__') throw new Error('请填写真实 Cookie，脱敏占位符不能作为新凭证');
  if (/[\x00-\x1f\x7f]/.test(cookie)) throw new Error('请只粘贴一行 Cookie，不要粘贴全部请求头');
  if (clear && cookie) throw new Error('不能同时填写和清空 Cookie');
  const sources = sourcesOf(config);
  const changeCookie = clear || Boolean(cookie);
  const sharedBackend = Object.hasOwn(config.engines || {}, 'bdziyi');
  if (changeCookie && sharedBackend) sources.bdziyi = { ...object(sources.bdziyi), cookie };
  for (const name of BDZIYI_MODES) {
    const source: Record<string, unknown> = { ...object(sources[name]) };
    if (enabled) source.enabled = enabled.includes(name);
    if (changeCookie) {
      if (sharedBackend) {
        delete source.cookie;
        if (source.cookies) {
          const cookies = { ...object(source.cookies) }; delete cookies.bdziyi; source.cookies = cookies;
        }
      } else {
        // A running older Ghost reads only per-mode fields. Keep compatibility
        // until its safe upgrade; the UI still asks for one Cookie only.
        Object.assign(source, { cookie });
        if (source.cookies) Object.assign(source, { cookies: { ...object(source.cookies), bdziyi: cookie } });
      }
    }
    sources[name] = source;
  }
  if (changeCookie && sources.bdziyi) sources.bdziyi = { ...object(sources.bdziyi), cookie };
  return {
    runner: {
      ...config.runner,
      enabled_sources: enabled ? [...new Set([...config.runner.enabled_sources.filter((name) => !BDZIYI_MODES.includes(name as BDZiyiMode)), ...enabled])] : [...config.runner.enabled_sources],
    },
    engines: {}, // Preserve engine keys, proxy and other settings in the old API.
    sources_yaml: stringify(sources),
    extra_yaml: config.extra_yaml,
  };
}
