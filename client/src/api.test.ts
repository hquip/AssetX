import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { api, getToken, setToken } from './api';

class MemoryStorage implements Storage {
  private values = new Map<string, string>();

  get length() {
    return this.values.size;
  }

  clear() {
    this.values.clear();
  }

  getItem(key: string) {
    return this.values.get(key) ?? null;
  }

  key(index: number) {
    return [...this.values.keys()][index] ?? null;
  }

  removeItem(key: string) {
    this.values.delete(key);
  }

  setItem(key: string, value: string) {
    this.values.set(key, value);
  }
}

describe('api', () => {
  beforeEach(() => {
    vi.stubGlobal('localStorage', new MemoryStorage());
    vi.stubGlobal('location', { pathname: '/assets', href: '/assets' });
  });

  afterEach(() => {
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  it('handles empty successful responses', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => new Response(null, { status: 204 })));

    await expect(api('/api/no-content')).resolves.toBeNull();
  });

  it('returns a non-JSON successful response as text', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => new Response('ready', { status: 200 })));

    await expect(api<string>('/api/status')).resolves.toBe('ready');
  });

  it('preserves plain-text gateway errors without throwing a JSON parse error', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => new Response('upstream unavailable', {
      status: 502,
      statusText: 'Bad Gateway',
    })));

    const request = api('/api/assets');
    await expect(request).rejects.toMatchObject({
      name: 'ApiError',
      status: 502,
      message: 'upstream unavailable',
      body: 'upstream unavailable',
    });
  });

  it('uses the HTTP status for HTML gateway errors', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => new Response('<html>proxy error</html>', {
      status: 502,
      statusText: 'Bad Gateway',
    })));

    await expect(api('/api/assets')).rejects.toMatchObject({ message: 'Bad Gateway' });
  });

  it('does not clear the session for an authorization-only 403', async () => {
    setToken('member-token');
    vi.stubGlobal('fetch', vi.fn(async () => new Response(JSON.stringify({ error: 'forbidden' }), {
      status: 403,
      headers: { 'Content-Type': 'application/json' },
    })));

    await expect(api('/api/tokens')).rejects.toMatchObject({ status: 403 });
    expect(getToken()).toBe('member-token');
    expect(location.href).toBe('/assets');
  });

  it('clears and redirects an expired authenticated session', async () => {
    setToken('expired-token');
    vi.stubGlobal('fetch', vi.fn(async () => new Response(JSON.stringify({
      error: '会员已过期',
      expire_at: '2026-01-01T00:00:00.000Z',
    }), {
      status: 403,
      headers: { 'Content-Type': 'application/json' },
    })));

    await expect(api('/api/assets')).rejects.toMatchObject({ status: 403 });
    expect(getToken()).toBeNull();
    expect(location.href).toBe('/login');
  });

  it('passes AbortSignal to fetch', async () => {
    const controller = new AbortController();
    const fetchMock = vi.fn(async (_path: RequestInfo | URL, init?: RequestInit) => {
      expect(init?.signal).toBe(controller.signal);
      return new Response(JSON.stringify({ ok: true }), { status: 200 });
    });
    vi.stubGlobal('fetch', fetchMock);

    await expect(api('/api/check', { signal: controller.signal })).resolves.toEqual({ ok: true });
    expect(fetchMock).toHaveBeenCalledOnce();
  });

  it('keeps failed registration on the public registration page', async () => {
    vi.stubGlobal('location', { pathname: '/register', href: '/register' });
    vi.stubGlobal('fetch', vi.fn(async () => new Response(JSON.stringify({ error: 'unauthorized' }), {
      status: 401,
      headers: { 'Content-Type': 'application/json' },
    })));

    await expect(api('/api/auth/register', {
      method: 'POST',
      body: JSON.stringify({}),
    })).rejects.toMatchObject({ status: 401 });
    expect(location.href).toBe('/register');
  });
});
