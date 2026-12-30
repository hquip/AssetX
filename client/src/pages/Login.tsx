import { useEffect, useRef, useState, type FormEvent } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { api, errorMessage, isAbortError, setToken } from '../api';
import { useAuth } from '../auth';
import { BrandLockup } from '../components/Brand';
import { Btn, Field } from '../components/ui';

export default function Login() {
  const nav = useNavigate();
  const { refresh } = useAuth();
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [err, setErr] = useState('');
  const [busy, setBusy] = useState(false);
  const request = useRef<AbortController | null>(null);

  useEffect(() => () => request.current?.abort(), []);

  async function onSubmit(e: FormEvent) {
    e.preventDefault();
    request.current?.abort();
    const controller = new AbortController();
    request.current = controller;
    setErr('');
    setBusy(true);
    try {
      const r = await api<{ token: string }>('/api/auth/login', {
        method: 'POST',
        body: JSON.stringify({ username, password }),
        signal: controller.signal,
      });
      setToken(r.token);
      await refresh(controller.signal);
      if (controller.signal.aborted) return;
      nav('/', { replace: true });
    } catch (error: unknown) {
      if (!isAbortError(error)) {
        const message = errorMessage(error, '登录失败');
        setErr(message === '会员已过期' ? '账号已过期，请向管理员获取续费链接。' : message);
      }
    } finally {
      if (!controller.signal.aborted) setBusy(false);
    }
  }

  return (
    <div className="min-h-screen bg-paper flex items-center justify-center p-6">
      <form
        onSubmit={onSubmit}
        className="w-full max-w-[380px] rounded-lg bg-white border border-slate-200 p-7"
      >
        <BrandLockup />
        <p className="mt-3 mb-6 text-sm text-slate-500">
          登录后检索资产、管理 SRC 范围，并接收采集节点上报。
        </p>
        <label className="block text-xs text-slate-500 mb-1">用户名</label>
        <Field
          className="w-full mb-3"
          value={username}
          onChange={(e) => setUsername(e.target.value)}
          autoComplete="username"
        />
        <label className="block text-xs text-slate-500 mb-1">密码</label>
        <Field
          type="password"
          className="w-full mb-4"
          value={password}
          onChange={(e) => setPassword(e.target.value)}
          autoComplete="current-password"
        />
        {err && <div className="mb-3 text-sm text-rose-600">{err}</div>}
        <Btn disabled={busy} variant="primary" className="w-full">
          {busy ? '登录中…' : '进入控制台'}
        </Btn>
        <div className="mt-4 text-center text-xs text-slate-500">
          持有邀请码？ <Link className="text-accent hover:text-accent-dim" to="/register">创建账号</Link>
        </div>
      </form>
    </div>
  );
}
