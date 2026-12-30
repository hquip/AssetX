import { AsyncResource } from 'node:async_hooks';

// Refreshes must not inherit a request transaction that may already have
// committed and released its PostgreSQL connection when setImmediate runs.
const refreshContext = new AsyncResource('assetx-query-cache-refresh');
type Entry = {
  at: number; value: unknown; refreshing: boolean;
  stale?: boolean; refreshAfter?: number; refreshInterval?: number;
};
const store = new Map<string, Entry>();
const pending = new Map<string, Promise<unknown>>();
let generation = 0;
export async function cached<T>(
  key: string,
  ttl: number,
  compute: () => T | Promise<T>,
): Promise<T> {
  const hit = store.get(key);
  if (hit) {
    if ((Date.now() - hit.at >= ttl || hit.stale) &&
        Date.now() >= (hit.refreshAfter ?? 0) && !hit.refreshing) {
      hit.refreshing = true;
      hit.stale = false;
      const gen = generation;
      setImmediate(() => refreshContext.runInAsyncScope(async () => {
        try {
          const value = await compute();
          if (gen === generation && store.get(key) === hit) {
            hit.value = value;
            hit.at = Date.now();
            hit.refreshAfter = hit.at + (hit.refreshInterval ?? 0);
          }
        } catch {
          hit.stale = true;
          hit.refreshAfter = Date.now() + (hit.refreshInterval ?? 15_000);
        } finally {
          hit.refreshing = false;
        }
      }));
    }
    return hit.value as T;
  }
  if (pending.has(key)) return pending.get(key) as Promise<T>;
  const gen = generation;
  const promise = Promise.resolve()
    .then(compute)
    .then((value) => {
      if (gen === generation) {
        if (store.size >= 512) store.delete(store.keys().next().value!);
        store.set(key, { at: Date.now(), value, refreshing: false });
      }
      return value;
    });
  pending.set(key, promise);
  try {
    return await promise;
  } finally {
    if (pending.get(key) === promise) pending.delete(key);
  }
}

/** Data notifications must not turn every read into a cold query. Each caller
 * still authorizes the request before looking up its visibility-specific key.
 * Keep a last successful snapshot and merge concurrent refreshes. Explicit
 * application edits retain invalidateCache()'s immediate hard invalidation. */
export function expireCache(prefix: string, refreshInterval = 15_000): void {
  for (const [key, hit] of store) {
    if (!key.startsWith(prefix)) continue;
    hit.stale = true;
    hit.refreshInterval = refreshInterval;
    hit.refreshAfter = Math.max(hit.refreshAfter ?? 0, hit.at + refreshInterval);
  }
}
export function invalidateCache(prefix?: string): void {
  generation++;
  for (const key of store.keys())
    if (prefix === undefined || key.startsWith(prefix)) store.delete(key);
  for (const key of pending.keys())
    if (prefix === undefined || key.startsWith(prefix)) pending.delete(key);
}
