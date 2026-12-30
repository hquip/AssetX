import { describe, expect, it, vi } from 'vitest';
import { loadAiTokenUsers, type EligibleUser } from './aiTokenUsers';

const user = (id: number, patch: Partial<EligibleUser> = {}): EligibleUser => ({
  id, username: `member${id}`, role: 'viewer', expire_at: null, ai_access_enabled: false, enabled: true, ...patch,
});

describe('AI token binding users', () => {
  it('finds an older administrator after the first 100 users and puts administrators first', async () => {
    const rows = Array.from({ length: 221 }, (_, i) => user(221 - i));
    rows[0] = user(221, { ai_access_enabled: true });
    rows[220] = user(1, { username: 'admin', role: 'admin' });
    const fetchPage = vi.fn(async (path: string) => {
      const page = Number(new URL(path, 'http://local').searchParams.get('page'));
      return { items: rows.slice((page - 1) * 100, page * 100), total: rows.length, page, size: 100 };
    });
    const result = await loadAiTokenUsers(fetchPage);
    expect(fetchPage).toHaveBeenCalledTimes(3);
    expect(result.items.map((item) => item.id)).toEqual([1, 221]);
  });

  it('keeps enabled administrators and authorized users while excluding expired, disabled or unauthorized accounts', async () => {
    const rows = [user(1, { role: 'admin' }), user(2, { ai_access_enabled: true }),
      user(3), user(4, { role: 'admin', enabled: false }),
      user(5, { ai_access_enabled: true, expire_at: '2000-01-01T00:00:00Z' }),
      user(6, { role: 'admin', expire_at: 'invalid-date' })];
    const result = await loadAiTokenUsers(async () => ({ items: rows, total: rows.length, page: 1, size: 100 }));
    expect(result.items.map((item) => item.id)).toEqual([1, 2]);
  });

  it('deduplicates accounts if the directory changes during pagination', async () => {
    const fetchPage = vi.fn().mockResolvedValueOnce({ items: [user(1, { role: 'admin' })], total: 2, page: 1, size: 1 })
      .mockResolvedValueOnce({ items: [user(1, { role: 'admin' })], total: 2, page: 2, size: 1 });
    expect((await loadAiTokenUsers(fetchPage)).items).toHaveLength(1);
  });

  it('reports incomplete pagination instead of silently returning a truncated selector', async () => {
    const fetchPage = vi.fn().mockResolvedValueOnce({ items: [user(1)], total: 2, page: 1, size: 1 })
      .mockResolvedValueOnce({ items: [], total: 2, page: 2, size: 1 });
    await expect(loadAiTokenUsers(fetchPage)).rejects.toThrow('未完整加载');
  });

  it('stops pagination when a refresh cancels the earlier request', async () => {
    const controller = new AbortController();
    const fetchPage = vi.fn(async () => {
      controller.abort();
      return { items: [user(1)], total: 200, page: 1, size: 100 };
    });
    await expect(loadAiTokenUsers(fetchPage, controller.signal)).rejects.toMatchObject({ name: 'AbortError' });
    expect(fetchPage).toHaveBeenCalledTimes(1);
  });
});
