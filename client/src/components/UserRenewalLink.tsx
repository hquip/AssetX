import { useEffect, useState, type FormEvent } from 'react';
import { api, errorMessage, isAbortError } from '../api';
import { fmtTime } from '../lib';
import { Btn, ErrorBanner, Field } from './ui';

interface RenewalAccount {
  id: number;
  username: string;
  role: string;
  enabled: boolean;
  expire_at: string | null;
}

interface SharedLink {
  id: number;
  days: number;
  max_uses: number;
  used_count: number;
  expires_at: string;
}

export default function UserRenewalLink({ user, disabled }: { user?: RenewalAccount; disabled: boolean }) {
  const shared = !user;
  const [open, setOpen] = useState(false);
  const [days, setDays] = useState('30');
  const [maxUses, setMaxUses] = useState('5');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [copied, setCopied] = useState(false);
  const [issued, setIssued] = useState<{ url: string; expires_at: string } | null>(null);
  const [links, setLinks] = useState<SharedLink[]>([]);
  const [listError, setListError] = useState('');

  useEffect(() => {
    if (!open || !shared) return;
    const controller = new AbortController();
    setLinks([]);
    setListError('');
    api<{ items: SharedLink[] }>('/api/renewal-links/shared', { signal: controller.signal })
      .then(({ items }) => setLinks(items))
      .catch((err: unknown) => { if (!isAbortError(err)) setListError(errorMessage(err, '使用记录加载失败')); });
    return () => controller.abort();
  }, [open, shared]);

  if (user && (!user.enabled || !user.expire_at || user.role === 'admin')) return null;

  async function issue(event: FormEvent) {
    event.preventDefault();
    if (busy) return;
    setBusy(true);
    setError('');
    try {
      const path = user ? `/api/users/${user.id}/renewal-link` : '/api/renewal-links/shared';
      const body = user ? { days: Number(days) } : { days: Number(days), max_uses: Number(maxUses) };
      const result = await api<SharedLink & { token: string }>(path, {
        method: 'POST', body: JSON.stringify(body),
      });
      const url = new URL('/renew', location.origin);
      url.hash = new URLSearchParams({ token: result.token }).toString();
      setIssued({ url: url.href, expires_at: result.expires_at });
    } catch (err: unknown) {
      setError(errorMessage(err, '生成续费链接失败'));
    } finally {
      setBusy(false);
    }
  }

  function close() {
    if (busy) return;
    setOpen(false);
    setIssued(null);
    setCopied(false);
    setError('');
  }

  async function copy(url: string) {
    try {
      await navigator.clipboard.writeText(url);
      setCopied(true);
      setError('');
    } catch {
      setError('复制失败，请选中链接手动复制。');
    }
  }

  return (
    <>
      <button type="button" disabled={disabled} className="p-1.5 text-xs text-accent disabled:opacity-40"
        aria-label={user ? `生成 ${user.username} 的续费链接` : undefined} onClick={() => setOpen(true)}>
        {shared ? '共享续费链接' : '续费链接'}
      </button>
      {open && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/30 p-4 text-left" style={{ whiteSpace: 'normal' }}
          onKeyDown={(e) => { if (e.key === 'Escape') close(); }}>
          <section role="dialog" aria-modal="true" aria-label={shared ? '共享续费链接' : '生成续费链接'}
            className="w-full max-w-lg overflow-y-auto rounded-lg border border-slate-200 bg-white p-4 shadow-xl" style={{ maxHeight: '85dvh' }}>
            <h3 className="mb-3 break-all text-sm font-medium text-slate-900">{user ? `续费链接 · ${user.username}` : '共享续费链接'}</h3>
            <ErrorBanner message={error} />
            {issued ? (
              <div className="space-y-3">
                <label className="block text-sm text-slate-700">续费链接
                  <Field autoFocus readOnly className="mt-1 w-full" value={issued.url} onFocus={(e) => e.currentTarget.select()} />
                </label>
                <p className="text-xs text-slate-500">{shared ? `最多 ${maxUses} 个账号使用` : '可使用一次'}，链接有效期至 {fmtTime(issued.expires_at)}</p>
                <div className="flex justify-end gap-2">
                  <Btn type="button" onClick={close}>关闭</Btn>
                  <Btn type="button" variant="primary" onClick={() => void copy(issued.url)}>{copied ? '已复制' : '复制链接'}</Btn>
                </div>
              </div>
            ) : (
              <form className="space-y-3" onSubmit={issue}>
                <label className="block text-sm text-slate-700">续费天数
                  <Field autoFocus type="number" min={1} max={3650} required className="mt-1 w-full" value={days} onChange={(e) => setDays(e.target.value)} />
                </label>
                {shared ? (
                  <label className="block text-sm text-slate-700">最多使用人数
                    <Field type="number" min={1} max={1000} required className="mt-1 w-full" value={maxUses} onChange={(e) => setMaxUses(e.target.value)} />
                  </label>
                ) : <p className="text-xs text-slate-500">生成新链接会替换该账号之前的链接。</p>}
                <div className="flex justify-end gap-2">
                  <Btn type="button" disabled={busy} onClick={close}>取消</Btn>
                  <Btn type="submit" variant="primary" disabled={busy}>{busy ? '生成中…' : '生成链接'}</Btn>
                </div>
              </form>
            )}
            {shared && !issued && (
              <div className="mt-4 border-t border-slate-200 pt-3 text-xs text-slate-600">
                <div className="mb-2 font-medium">最近使用记录</div>
                <ErrorBanner message={listError} />
                <ul className="space-y-2">
                  {links.map((item) => (
                    <li key={item.id} className="flex flex-wrap justify-between gap-2">
                      <span>#{item.id} · {item.days} 天 · 已用 {item.used_count} / {item.max_uses}</span>
                      <span>{Date.parse(item.expires_at) <= Date.now() ? '已过期' : `有效期至 ${fmtTime(item.expires_at)}`}</span>
                    </li>
                  ))}
                </ul>
              </div>
            )}
          </section>
        </div>
      )}
    </>
  );
}
