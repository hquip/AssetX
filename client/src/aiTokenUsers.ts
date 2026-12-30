import type { PageResult } from './types';

export interface EligibleUser {
  id: number;
  username: string;
  role: string;
  expire_at: string | null;
  ai_access_enabled: boolean;
  enabled?: boolean;
}

type FetchPage = (path: string, init: { signal?: AbortSignal }) => Promise<PageResult<EligibleUser>>;

// Filter only after reading every page: older administrators are otherwise
// silently lost behind the first 100 newly registered accounts.
export async function loadAiTokenUsers(fetchPage: FetchPage, signal?: AbortSignal): Promise<PageResult<EligibleUser>> {
  const users = new Map<number, EligibleUser>();
  let page = 1;
  let total = 0;
  let size = 100;
  do {
    signal?.throwIfAborted();
    const result = await fetchPage(`/api/users?page=${page}&size=100&enabled=true`, { signal });
    signal?.throwIfAborted();
    if (!Array.isArray(result.items) || !Number.isFinite(result.total) || !Number.isFinite(result.size) || result.size < 1) {
      throw new Error('用户列表分页数据无效，请刷新重试');
    }
    total = result.total;
    size = result.size;
    if (result.items.length === 0 && (page - 1) * size < total) {
      throw new Error('用户列表未完整加载，请刷新重试');
    }
    for (const item of result.items) users.set(item.id, item);
    page += 1;
  } while ((page - 1) * size < total);
  const now = Date.now();
  const items = [...users.values()].filter((item) => (
    item.enabled !== false
    && (!item.expire_at || Date.parse(item.expire_at) > now)
    && (item.role === 'admin' || item.ai_access_enabled)
  )).sort((a, b) => (
    Number(b.role === 'admin') - Number(a.role === 'admin')
    || a.username.localeCompare(b.username, 'zh-CN', { numeric: true })
    || a.id - b.id
  ));
  return { items, total: items.length, page: 1, size: items.length };
}
