import { api, getToken, qs } from './api';
import type { PageResult, Scope, Vendor } from './types';

const CACHE_MS = 30_000;

interface CacheSlot<T> {
  value?: T;
  expiresAt: number;
  pending?: Promise<T>;
  version: number;
}

const vendors: CacheSlot<Vendor[]> = { expiresAt: 0, version: 0 };
const scopes: CacheSlot<Scope[]> = { expiresAt: 0, version: 0 };
const vendorPages = new Map<string, CacheSlot<PageResult<Vendor>>>();
const scopePages = new Map<string, CacheSlot<PageResult<Scope>>>();
let sessionToken = getToken();

function resetSlot<T>(slot: CacheSlot<T>) {
  slot.value = undefined;
  slot.expiresAt = 0;
  slot.pending = undefined;
  slot.version += 1;
}

function syncSession() {
  const current = getToken();
  if (current === sessionToken) return;
  sessionToken = current;
  resetSlot(vendors);
  resetSlot(scopes);
  clearPages(vendorPages);
  clearPages(scopePages);
}

function clearPages<T>(pages: Map<string, CacheSlot<T>>) {
  pages.forEach(resetSlot);
  pages.clear();
}

function aborted(): DOMException {
  return new DOMException('The operation was aborted.', 'AbortError');
}

function waitFor<T>(promise: Promise<T>, signal?: AbortSignal): Promise<T> {
  if (!signal) return promise;
  if (signal.aborted) return Promise.reject(aborted());

  return new Promise<T>((resolve, reject) => {
    const onAbort = () => reject(aborted());
    signal.addEventListener('abort', onAbort, { once: true });
    promise.then(
      (value) => {
        signal.removeEventListener('abort', onAbort);
        resolve(value);
      },
      (error) => {
        signal.removeEventListener('abort', onAbort);
        reject(error);
      },
    );
  });
}

function getList<T>(
  slot: CacheSlot<T[]>,
  path: string,
  signal?: AbortSignal,
): Promise<T[]> {
  syncSession();
  if (slot.value && slot.expiresAt > Date.now()) {
    return waitFor(Promise.resolve(slot.value), signal);
  }

  if (!slot.pending) {
    const version = slot.version;
    slot.pending = api<{ items: T[] }>(path)
      .then((result) => {
        const items = Array.isArray(result.items) ? result.items : [];
        if (slot.version === version) {
          slot.value = items;
          slot.expiresAt = Date.now() + CACHE_MS;
        }
        return items;
      })
      .finally(() => {
        if (slot.version === version) slot.pending = undefined;
      });
  }
  return waitFor(slot.pending, signal);
}

export function getVendors(signal?: AbortSignal): Promise<Vendor[]> {
  return getList(vendors, '/api/vendors', signal);
}

export function getScopes(signal?: AbortSignal): Promise<Scope[]> {
  return getList(scopes, '/api/scopes', signal);
}

function getPage<T>(
  pages: Map<string, CacheSlot<PageResult<T>>>,
  path: string,
  page: number,
  size: number,
  q: string,
  signal?: AbortSignal,
): Promise<PageResult<T>> {
  syncSession();
  // 关键词要进缓存键：否则换了搜索词还会命中上一次的整页结果。
  const key = `${page}:${size}:${q}`;
  let slot = pages.get(key);
  if (!slot) {
    slot = { expiresAt: 0, version: 0 };
    pages.set(key, slot);
  }
  if (slot.value && slot.expiresAt > Date.now()) {
    return waitFor(Promise.resolve(slot.value), signal);
  }
  if (!slot.pending) {
    const version = slot.version;
    slot.pending = api<PageResult<T>>(`${path}${qs({ page, size, q })}`)
      .then((result) => {
        if (slot?.version === version) {
          slot.value = result;
          slot.expiresAt = Date.now() + CACHE_MS;
        }
        return result;
      })
      .finally(() => {
        if (slot?.version === version) slot.pending = undefined;
      });
  }
  return waitFor(slot.pending, signal);
}

export function getVendorPage(page: number, size: number, q = '', signal?: AbortSignal) {
  return getPage(vendorPages, '/api/vendors', page, size, q, signal);
}

export function getScopePage(page: number, size: number, q = '', signal?: AbortSignal) {
  return getPage(scopePages, '/api/scopes', page, size, q, signal);
}

export function invalidateVendors() {
  resetSlot(vendors);
  clearPages(vendorPages);
}

export function invalidateScopes() {
  resetSlot(scopes);
  clearPages(scopePages);
}
