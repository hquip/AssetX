import { useEffect, useRef, useState, type FormEvent } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { api, errorMessage, isAbortError, setToken } from '../api';
import { useAuth } from '../auth';
import { BrandLockup } from '../components/Brand';
import { Btn, Field } from '../components/ui';
import type { User } from '../types';

export default function Register() {
  const navigate = useNavigate();
  const { refresh } = useAuth();
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [inviteCode, setInviteCode] = useState('');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const request = useRef<AbortController | null>(null);

  useEffect(() => {
    const params = new URLSearchParams(location.hash.replace(/^#/, ''));
    const code = params.get('code');
    if (code) {
      setInviteCode(code);
      history.replaceState(null, '', '/register');
    }
    return () => request.current?.abort();
  }, []);

  async function submit(event: FormEvent) {
    event.preventDefault();
    const cleanUsername = username.trim();
    const cleanInvite = inviteCode.trim();
    setError('');
    if (!cleanUsername || !cleanInvite) {
      setError('请输入用户名和邀请码');
      return;
    }
    if (password.length < 12) {
      setError('密码至少需要 12 位');
      return;
    }
    if (password !== confirmPassword) {
      setError('两次输入的密码不一致');
      return;
    }
    request.current?.abort();
    const controller = new AbortController();
    request.current = controller;
    setBusy(true);
    try {
      const result = await api<{ token: string; user: User }>('/api/auth/register', {
        method: 'POST',
        body: JSON.stringify({
          username: cleanUsername,
          password,
          invite_code: cleanInvite,
        }),
        signal: controller.signal,
      });
      setToken(result.token);
      await refresh(controller.signal);
      if (!controller.signal.aborted) navigate('/', { replace: true });
    } catch (requestError: unknown) {
      if (!isAbortError(requestError)) setError(errorMessage(requestError, '注册失败'));
    } finally {
      if (!controller.signal.aborted) setBusy(false);
    }
  }

  return (
    <div className="flex min-h-screen items-center justify-center bg-paper p-4 sm:p-6">
      <form onSubmit={submit} className="w-full max-w-[400px] rounded-lg border border-slate-200 bg-white p-5 sm:p-7">
        <BrandLockup />
        <h1 className="mt-5 text-base font-semibold text-slate-900">邀请码注册</h1>
        <div className="mt-4 space-y-3">
          <label className="block text-xs text-slate-500">用户名
            <Field className="mt-1 w-full" required maxLength={64} autoComplete="username" value={username} onChange={(event) => setUsername(event.target.value)} />
          </label>
          <label className="block text-xs text-slate-500">邀请码
            <Field className="mt-1 w-full font-mono" required maxLength={256} autoComplete="off" value={inviteCode} onChange={(event) => setInviteCode(event.target.value)} />
          </label>
          <label className="block text-xs text-slate-500">密码
            <Field className="mt-1 w-full" required minLength={12} maxLength={256} type="password" autoComplete="new-password" value={password} onChange={(event) => setPassword(event.target.value)} />
          </label>
          <label className="block text-xs text-slate-500">确认密码
            <Field className="mt-1 w-full" required minLength={12} maxLength={256} type="password" autoComplete="new-password" value={confirmPassword} onChange={(event) => setConfirmPassword(event.target.value)} />
          </label>
        </div>
        {error && <div className="mt-3 rounded-md border border-rose-200 bg-rose-50 px-3 py-2 text-sm text-rose-700">{error}</div>}
        <Btn disabled={busy} variant="primary" className="mt-4 w-full">
          {busy ? '注册中…' : '注册并进入控制台'}
        </Btn>
        <div className="mt-4 text-center text-xs text-slate-500">
          已有账号？ <Link className="text-accent hover:text-accent-dim" to="/login">返回登录</Link>
        </div>
      </form>
    </div>
  );
}
