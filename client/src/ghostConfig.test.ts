import { describe, expect, it } from 'vitest';
import { parse } from 'yaml';
import { bdziyiConfigPayload, bdziyiConfigState, BDZIYI_MODES, type GhostConfig } from './ghostConfig';

const config: GhostConfig = {
  runner: { enabled_sources: ['ct_log', 'bdziyi_ze'], proxy: '', max_concurrency: 10 },
  sources_yaml: 'bdziyi_ze:\n  cookie: __GHOST_SECRET__\n  max_pages: 5\n  page_size: 200\nother:\n  key: __GHOST_SECRET__\n',
  extra_yaml: 'nested:\n  token: __GHOST_SECRET__\n',
};
describe('BDZiyi quick configuration through the existing Ghost API', () => {
  it('shows stored credentials as configured without exposing them', () => {
    const states = bdziyiConfigState(config);
    expect(states.find((s) => s.name === 'bdziyi_ze')).toEqual({ name: 'bdziyi_ze', configured: true, enabled: true });
    expect(states.find((s) => s.name === 'bdziyi_icp')?.enabled).toBe(false);
  });
  it('writes one Cookie to all adapters, preserving paging and unrelated secrets', () => {
    const payload = bdziyiConfigPayload(config, 'Cookie: session=test', false, [...BDZIYI_MODES]);
    const sources = parse(payload.sources_yaml);
    for (const name of BDZIYI_MODES) expect(sources[name].cookie).toBe('session=test');
    expect(sources.bdziyi_icp.enabled).toBe(true);
    expect(sources.bdziyi_ze.max_pages).toBe(5);
    expect(sources.bdziyi_ze.page_size).toBe(200);
    expect(sources.other.key).toBe('__GHOST_SECRET__');
    expect(payload.extra_yaml).toBe(config.extra_yaml);
    expect(payload.runner.enabled_sources).toContain('ct_log');
    expect(payload.engines).toEqual({});
  });
  it('blank input preserves the credential placeholder for server restoration', () => {
    const payload = bdziyiConfigPayload(config, '', false, ['bdziyi_ze']);
    expect(parse(payload.sources_yaml).bdziyi_ze.cookie).toBe('__GHOST_SECRET__');
  });
  it('explicit clearing removes all Cookies and disabling removes only the chosen modes', () => {
    const payload = bdziyiConfigPayload(config, '', true, []);
    const sources = parse(payload.sources_yaml);
    for (const name of BDZIYI_MODES) expect(sources[name].cookie).toBe('');
    expect(payload.runner.enabled_sources).toEqual(['ct_log']);
  });
  it('rejects placeholders, header injection and conflicting clear/new input', () => {
    for (const [cookie, clear] of [['__GHOST_SECRET__', false], ['a=1\nOther: x', false], ['a=1', true]] as const) {
      expect(() => bdziyiConfigPayload(config, cookie, clear, [])).toThrow();
    }
  });
  it('stores only one shared Cookie on the unified backend and preserves mode selection', () => {
    const current = { ...config, engines: { bdziyi: {} } };
    const payload = bdziyiConfigPayload(current, 'session=shared', false);
    const sources = parse(payload.sources_yaml);
    expect(sources.bdziyi.cookie).toBe('session=shared');
    for (const name of BDZIYI_MODES) expect(sources[name].cookie).toBeUndefined();
    expect(payload.sources_yaml.match(/session=shared/g)).toHaveLength(1);
    expect(payload.runner.enabled_sources).toEqual(config.runner.enabled_sources);
    expect(sources.bdziyi_ze.max_pages).toBe(5);
  });
  it('recognizes the single shared value for all adapters', () => {
    const states = bdziyiConfigState({ ...config, sources_yaml: 'bdziyi:\n  cookie: __GHOST_SECRET__\n' });
    expect(states.every((item) => item.configured)).toBe(true);
  });
});
