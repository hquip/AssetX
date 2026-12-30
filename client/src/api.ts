const TOKEN_KEY = 'ax_jwt';

export function getToken(): string | null {
  return localStorage.getItem(TOKEN_KEY);
}

export function setToken(t: string) {
  localStorage.setItem(TOKEN_KEY, t);
}

export function clearToken() {
  localStorage.removeItem(TOKEN_KEY);
}

export class ApiError extends Error {
  status: number;
  body: unknown;
  constructor(status: number, message: string, body?: unknown) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.body = body;
  }
}

export function isAbortError(error: unknown): boolean {
  return typeof DOMException !== 'undefined' && error instanceof DOMException
    ? error.name === 'AbortError'
    : Boolean(error && typeof error === 'object' && 'name' in error && error.name === 'AbortError');
}

export function errorMessage(error: unknown, fallback = '请求失败'): string {
  return error instanceof Error && error.message ? error.message : fallback;
}

async function readBody(res: Response): Promise<unknown> {
  if (res.status === 204 || res.status === 205) return null;
  const text = await res.text();
  if (!text.trim()) return null;

  try {
    return JSON.parse(text);
  } catch {
    return text;
  }
}

function bodyMessage(body: unknown, fallback: string): string {
  if (body && typeof body === 'object') {
    const value = (body as { error?: unknown; message?: unknown }).error
      ?? (body as { message?: unknown }).message;
    if (typeof value === 'string' && value.trim()) return value;
  }
  if (typeof body === 'string' && body.trim() && !/^\s*</.test(body)) {
    return body.trim().slice(0, 500);
  }
  return fallback || '请求失败';
}

function isExpiredResponse(status: number, body: unknown): boolean {
  if (status !== 403 || !body || typeof body !== 'object') return false;
  const data = body as { error?: unknown; message?: unknown; expire_at?: unknown };
  const message = String(data.error ?? data.message ?? '');
  return typeof data.expire_at === 'string' || /会员.*过期|membership.*expired/i.test(message);
}

function handleSessionFailure(path: string, status: number, body: unknown) {
  if (status !== 401 && !isExpiredResponse(status, body)) return;
  clearToken();
  const publicAuthRequest = path.includes('/api/auth/login') || path.includes('/api/auth/register');
  const publicAuthPage = typeof location !== 'undefined'
    && (location.pathname === '/login' || location.pathname === '/register' || location.pathname === '/renew');
  if (
    typeof location !== 'undefined'
    && !publicAuthRequest
    && !publicAuthPage
  ) {
    location.href = '/login';
  }
}

export async function api<T = unknown>(
  path: string,
  init: RequestInit = {},
): Promise<T> {
  const headers = new Headers(init.headers);
  if (!headers.has('Content-Type') && init.body && !(init.body instanceof FormData)) {
    headers.set('Content-Type', 'application/json');
  }
  const tok = getToken();
  if (tok && !headers.has('Authorization')) headers.set('Authorization', `Bearer ${tok}`);
  const res = await fetch(path, { ...init, headers });
  const data = await readBody(res);
  handleSessionFailure(path, res.status, data);
  if (!res.ok) {
    throw new ApiError(res.status, bodyMessage(data, res.statusText), data);
  }
  return data as T;
}

export function qs(params: Record<string, string | number | undefined | null>): string {
  const u = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) {
    if (v === undefined || v === null || v === '') continue;
    u.set(k, String(v));
  }
  const s = u.toString();
  return s ? `?${s}` : '';
}

export async function download(path: string, fallbackName: string, init: RequestInit = {}) {
  const headers = new Headers(init.headers);
  const tok = getToken();
  if (tok) headers.set('Authorization', `Bearer ${tok}`);
  const res = await fetch(path, { ...init, headers });
  if (!res.ok) {
    const data = await readBody(res);
    handleSessionFailure(path, res.status, data);
    throw new ApiError(res.status, bodyMessage(data, res.statusText), data);
  }
  const cd = res.headers.get('Content-Disposition') || '';
  const m = /filename="?([^";]+)"?/i.exec(cd);
  const name = m?.[1] || fallbackName;
  const blob = await res.blob();
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = name;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}
