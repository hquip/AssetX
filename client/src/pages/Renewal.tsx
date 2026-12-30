import { useEffect, useState, type FormEvent } from 'react';
import { Link, useLocation } from 'react-router-dom';
import { api, errorMessage, isAbortError } from '../api';
import { BrandLockup } from '../components/Brand';
import { Btn, ErrorBanner, Field } from '../components/ui';
import { fmtTime } from '../lib';

type RenewalInfo = { days: number; renewed_until: string | null } & (
  { shared?: false; username: string } | { shared: true; remaining_uses: number }
);

export default function Renewal() {
  const { hash } = useLocation();
  const token = new URLSearchParams(hash.slice(1)).get('token') || '';
  return <RenewalForm key={token} token={token} />;
}

function RenewalForm({ token }: { token: string }) {
  const [info, setInfo] = useState<RenewalInfo | null>(null);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');

  useEffect(() => {
    if (!/^xrenew_(?:share_)?[A-Za-z0-9_-]{43}$/.test(token)) {
      setError('续费链接不完整，请向管理员索取新的链接。');
      setLoading(false);
      return;
    }
    const controller = new AbortController();
    api<RenewalInfo>('/api/auth/renewal/preview', {
      method: 'POST', body: JSON.stringify({ token }), signal: controller.signal,
    }).then(setInfo).catch((err: unknown) => {
      if (!isAbortError(err)) setError(errorMessage(err, '续费链接暂时无法打开'));
    }).finally(() => {
      if (!controller.signal.aborted) setLoading(false);
    });
    return () => controller.abort();
  }, [token]);

  async function redeem(event: FormEvent) {
    event.preventDefault();
    if (!info || info.renewed_until || busy) return;
    setBusy(true);
    setError('');
    try {
      const { renewed_until } = await api<{ renewed_until: string }>('/api/auth/renewal/redeem', {
        method: 'POST', body: JSON.stringify(info.shared ? { token, username, password } : { token }),
      });
      setInfo({ ...info, renewed_until });
      setPassword('');
    } catch (err: unknown) {
      setError(errorMessage(err, '续费失败，请重试'));
      if (err instanceof Error && err.message === '此共享续费链接的名额已用完' && info.shared) {
        setInfo({ ...info, remaining_uses: 0 });
      }
    } finally {
      setBusy(false);
    }
  }

  return (
    <main className="min-h-screen bg-paper flex items-center justify-center p-6">
      <section className="w-full max-w-[380px] rounded-lg bg-white border border-slate-200 p-7">
        <BrandLockup />
        <h1 className="mt-5 mb-3 text-base font-semibold text-slate-900">账号续费</h1>
        {loading && <p role="status" className="text-sm text-slate-500">正在验证续费链接…</p>}
        <ErrorBanner message={error} />
        {info && (
          <form className="space-y-3 mt-3 text-sm" onSubmit={redeem}>
            {!info.shared && <p className="break-all text-slate-700">账号 {info.username}</p>}
            {info.renewed_until ? (
              <p role="status" className="text-emerald-700">续费成功，有效期至 {fmtTime(info.renewed_until)}</p>
            ) : (
              <>
                <p className="text-slate-700">延长 {info.days} 天</p>
                {info.shared && (
                  <>
                    <p className="text-slate-700">剩余名额 {info.remaining_uses}</p>
                    <label className="block text-slate-700">用户名
                      <Field className="mt-1 w-full" required autoComplete="username" value={username} onChange={(event) => setUsername(event.target.value)} />
                    </label>
                    <label className="block text-slate-700">密码
                      <Field type="password" className="mt-1 w-full" required autoComplete="current-password" value={password} onChange={(event) => setPassword(event.target.value)} />
                    </label>
                  </>
                )}
                <Btn type="submit" variant="primary" className="w-full" disabled={busy}>
                  {busy ? '续费中…' : '立即续费'}
                </Btn>
              </>
            )}
          </form>
        )}
        <Link className="block mt-4 text-center text-sm text-accent" to="/login">返回登录</Link>
      </section>
    </main>
  );
}
