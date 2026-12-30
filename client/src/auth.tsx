import { createContext, useContext, useEffect, useState, type ReactNode } from 'react';
import { api, clearToken, getToken, isAbortError } from './api';
import type { User } from './types';

interface AuthState {
  user: User | null;
  loading: boolean;
  refresh: (signal?: AbortSignal) => Promise<void>;
  logout: () => void;
}

const Ctx = createContext<AuthState>({
  user: null,
  loading: true,
  refresh: async () => {},
  logout: () => {},
});

export function AuthProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<User | null>(null);
  const [loading, setLoading] = useState(true);

  const refresh = async (signal?: AbortSignal) => {
    if (!getToken()) {
      if (!signal?.aborted) {
        setUser(null);
        setLoading(false);
      }
      return;
    }
    try {
      const me = await api<{ user: User }>('/api/auth/me', { signal });
      setUser(me.user);
    } catch (error: unknown) {
      if (isAbortError(error)) return;
      setUser(null);
      clearToken();
    } finally {
      if (!signal?.aborted) setLoading(false);
    }
  };

  useEffect(() => {
    const controller = new AbortController();
    void refresh(controller.signal);
    return () => controller.abort();
  }, []);

  const logout = async () => {
    clearToken();
    setUser(null);
    // Revoke the separate HttpOnly Ghost session before leaving this origin.
    try {
      await fetch('/api/ghost/session', { method: 'DELETE', signal: AbortSignal.timeout(2000) });
    } catch { /* Login still exits if the service is temporarily unavailable. */ }
    location.href = '/login';
  };

  return <Ctx.Provider value={{ user, loading, refresh, logout }}>{children}</Ctx.Provider>;
}

export function useAuth() {
  return useContext(Ctx);
}
