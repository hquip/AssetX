import { useEffect, useRef, useState, type FormEvent, type ReactNode } from 'react';
import { KeyRound, Pencil, Plus, Search, Trash2, X } from 'lucide-react';
import { api, errorMessage, isAbortError, qs } from '../api';
import { useAuth } from '../auth';
import { fmtTime } from '../lib';
import type { SrcQuotaState } from '../types';
import { Pager } from './Pager';
import UserRenewalLink from './UserRenewalLink';
import { Btn, EmptyState, ErrorBanner, Field, LoadingBlock, Panel, PanelTitle, Select } from './ui';

type UserRole = 'admin' | 'operator' | 'viewer';
type UserPlan = 'trial' | 'member';

interface ManagedUser {
  id: number;
  username: string;
  role: UserRole;
  plan: UserPlan;
  expire_at: string | null;
  enabled: boolean;
  ai_access_enabled: boolean;
  created_at: string;
  /** -1 = 全开。注意会员/管理员/操作员无论这里存什么都不受限，看 src.unlimited */
  src_quota: number;
  src_swap_limit: number;
  src_swap_used: number;
  src: SrcQuotaState;
}

interface AuditLog {
  id: number;
  actor_username: string;
  action: string;
  target_type: string;
  target_id: string | null;
  created_at: string;
}

interface PageResult<T> {
  items: T[];
  total: number;
  page: number;
  size: number;
}

interface EditorState {
  user: ManagedUser;
  role: UserRole;
  plan: UserPlan;
  expireAt: string;
  enabled: boolean;
  aiAccessEnabled: boolean;
  srcUnlimited: boolean;
  srcQuota: string;
  srcSwapLimit: string;
  srcSwapReset: boolean;
}

const roleLabels: Record<UserRole, string> = {
  admin: '管理员',
  operator: '操作员',
  viewer: '只读用户',
};

const actionLabels: Record<string, string> = {
  'user.create': '创建用户',
  'user.update': '编辑用户',
  'user.delete': '删除用户',
  'user.password.reset': '重置密码',
  'user.password.change': '修改密码',
  'user.renewal.issue': '生成续费链接',
  'user.renewal.share': '生成共享续费链接',
  'user.renewal.redeem': '续费到账',
  'invite.create': '创建邀请码',
  'invite.update': '修改邀请码',
  'invite.delete': '删除邀请码',
  'invite.redeem': '使用邀请码注册',
  'ai_token.create': '创建 AI Token',
  'ai_token.update': '更新 AI Token',
  'ai_token.delete': '撤销 AI Token',
  'user.src.pick': '选择 SRC',
};

function dateTimeLocal(value: string | null): string {
  if (!value) return '';
  const date = new Date(value);
  if (!Number.isFinite(date.getTime())) return '';
  const local = new Date(date.getTime() - date.getTimezoneOffset() * 60_000);
  return local.toISOString().slice(0, 16);
}

function isoDate(value: string): string | null {
  if (!value) return null;
  const date = new Date(value);
  return Number.isFinite(date.getTime()) ? date.toISOString() : null;
}

function initialTrialExpiry(): string {
  return dateTimeLocal(new Date(Date.now() + 7 * 86_400_000).toISOString());
}

function Modal({
  title,
  children,
  onClose,
}: {
  title: string;
  children: ReactNode;
  onClose: () => void;
}) {
  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/30 p-4" onMouseDown={onClose}>
      <div
        className="w-full max-w-lg rounded-lg border border-slate-200 bg-white shadow-xl"
        onMouseDown={(event) => event.stopPropagation()}
      >
        <div className="flex h-12 items-center justify-between border-b border-slate-200 px-4">
          <h3 className="text-sm font-medium text-slate-900">{title}</h3>
          <button type="button" title="关闭" aria-label="关闭" className="p-1 text-slate-400 hover:text-slate-700" onClick={onClose}>
            <X size={17} />
          </button>
        </div>
        <div className="p-4">{children}</div>
      </div>
    </div>
  );
}

export default function UserManagement() {
  const { user: currentUser } = useAuth();
  const [items, setItems] = useState<ManagedUser[]>([]);
  const [total, setTotal] = useState(0);
  const [page, setPage] = useState(1);
  const [size, setSize] = useState(10);
  const [query, setQuery] = useState('');
  const [search, setSearch] = useState('');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [role, setRole] = useState<UserRole>('viewer');
  const [plan, setPlan] = useState<UserPlan>('trial');
  const [expireAt, setExpireAt] = useState(initialTrialExpiry);
  const [createAiAccess, setCreateAiAccess] = useState(false);
  // 建号时只给几个常用档位，细调（含替换次数）在编辑弹窗里做。
  const [createSrcQuota, setCreateSrcQuota] = useState('2');

  const [editor, setEditor] = useState<EditorState | null>(null);
  const [resetUser, setResetUser] = useState<ManagedUser | null>(null);
  const [resetPassword, setResetPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');

  const [auditItems, setAuditItems] = useState<AuditLog[]>([]);
  const [auditTotal, setAuditTotal] = useState(0);
  const [auditPage, setAuditPage] = useState(1);
  const [auditSize, setAuditSize] = useState(10);
  const loadUsersRequest = useRef<AbortController | null>(null);
  const loadAuditRequest = useRef<AbortController | null>(null);
  const actionRequest = useRef<AbortController | null>(null);

  async function loadUsers() {
    loadUsersRequest.current?.abort();
    const controller = new AbortController();
    loadUsersRequest.current = controller;
    setLoading(true);
    setError('');
    try {
      const result = await api<PageResult<ManagedUser>>(`/api/users${qs({ page, size, q: search })}`, {
        signal: controller.signal,
      });
      setItems(Array.isArray(result.items) ? result.items : []);
      setTotal(result.total || 0);
    } catch (requestError: unknown) {
      if (!isAbortError(requestError)) setError(errorMessage(requestError, '用户列表加载失败'));
    } finally {
      if (!controller.signal.aborted) setLoading(false);
    }
  }

  async function loadAudit() {
    loadAuditRequest.current?.abort();
    const controller = new AbortController();
    loadAuditRequest.current = controller;
    try {
      const result = await api<PageResult<AuditLog>>(`/api/users/audit${qs({
        page: auditPage,
        size: auditSize,
      })}`, { signal: controller.signal });
      setAuditItems(Array.isArray(result.items) ? result.items : []);
      setAuditTotal(result.total || 0);
    } catch (requestError: unknown) {
      if (!isAbortError(requestError)) setError(errorMessage(requestError, '审计记录加载失败'));
    }
  }

  useEffect(() => {
    void loadUsers();
    return () => loadUsersRequest.current?.abort();
  }, [page, size, search]);

  useEffect(() => {
    void loadAudit();
    return () => loadAuditRequest.current?.abort();
  }, [auditPage, auditSize]);

  useEffect(() => () => actionRequest.current?.abort(), []);

  useEffect(() => {
    const pages = Math.max(1, Math.ceil(total / size));
    if (page > pages) setPage(pages);
  }, [page, size, total]);

  function startAction(): AbortController {
    actionRequest.current?.abort();
    const controller = new AbortController();
    actionRequest.current = controller;
    setBusy(true);
    setError('');
    return controller;
  }

  async function refreshAfterWrite(controller: AbortController) {
    if (controller.signal.aborted) return;
    await Promise.all([loadUsers(), loadAudit()]);
  }

  async function createUser(event: FormEvent) {
    event.preventDefault();
    const cleanUsername = username.trim();
    if (!cleanUsername) {
      setError('请输入用户名');
      return;
    }
    if (password.length < 12) {
      setError('密码至少需要 12 位');
      return;
    }
    const controller = startAction();
    try {
      await api('/api/users', {
        method: 'POST',
        body: JSON.stringify({
          username: cleanUsername,
          password,
          role,
          plan,
          expire_at: isoDate(expireAt),
          ai_access_enabled: role === 'admin' || createAiAccess,
          // 会员与管理员/操作员本来就不受 SRC 限制，存 -1 免得降级成试用后突然被锁。
          src_quota: plan === 'member' || role !== 'viewer' ? -1 : Number(createSrcQuota),
        }),
        signal: controller.signal,
      });
      setUsername('');
      setPassword('');
      setRole('viewer');
      setPlan('trial');
      setExpireAt(initialTrialExpiry());
      setCreateAiAccess(false);
      setCreateSrcQuota('2');
      setPage(1);
      await refreshAfterWrite(controller);
    } catch (requestError: unknown) {
      if (!isAbortError(requestError)) setError(errorMessage(requestError, '用户创建失败'));
    } finally {
      if (!controller.signal.aborted) setBusy(false);
    }
  }

  function openEditor(item: ManagedUser) {
    setEditor({
      user: item,
      role: item.role,
      plan: item.plan,
      expireAt: dateTimeLocal(item.expire_at),
      enabled: item.enabled,
      aiAccessEnabled: item.ai_access_enabled,
      srcUnlimited: item.src_quota < 0,
      // 全开时输入框里先摆个 2，切到「限定个数」就是它 —— 不能显示 -1 让人改。
      srcQuota: item.src_quota < 0 ? '2' : String(item.src_quota),
      srcSwapLimit: String(item.src_swap_limit),
      srcSwapReset: false,
    });
    setError('');
  }

  async function saveUser(event: FormEvent) {
    event.preventDefault();
    if (!editor) return;
    const quota = editor.srcUnlimited ? -1 : Number(editor.srcQuota);
    const swapLimit = Number(editor.srcSwapLimit);
    if (!Number.isInteger(quota) || quota < -1 || quota > 1000) {
      setError('SRC 额度必须是 0 到 1000 的整数');
      return;
    }
    if (!Number.isInteger(swapLimit) || swapLimit < 0 || swapLimit > 1000) {
      setError('可替换次数必须是 0 到 1000 的整数');
      return;
    }
    // 额度调小时后端会按挑选先后裁掉多出来的，先说清楚再提交。
    const picked = editor.user.src.vendor_ids.length;
    if (quota >= 0 && picked > quota && !confirm(
      `「${editor.user.username}」当前选了 ${picked} 个 SRC，额度调到 ${quota} 后会保留最早选的 ${quota} 个，其余取消。继续？`,
    )) return;
    const controller = startAction();
    try {
      await api(`/api/users/${editor.user.id}`, {
        method: 'PATCH',
        body: JSON.stringify({
          role: editor.role,
          plan: editor.plan,
          expire_at: isoDate(editor.expireAt),
          enabled: editor.enabled,
          ai_access_enabled: editor.aiAccessEnabled,
          src_quota: quota,
          src_swap_limit: swapLimit,
          src_swap_reset: editor.srcSwapReset,
        }),
        signal: controller.signal,
      });
      setEditor(null);
      await refreshAfterWrite(controller);
    } catch (requestError: unknown) {
      if (!isAbortError(requestError)) setError(errorMessage(requestError, '用户更新失败'));
    } finally {
      if (!controller.signal.aborted) setBusy(false);
    }
  }

  function openReset(item: ManagedUser) {
    setResetUser(item);
    setResetPassword('');
    setConfirmPassword('');
    setError('');
  }

  async function submitReset(event: FormEvent) {
    event.preventDefault();
    if (!resetUser) return;
    if (resetPassword.length < 12) {
      setError('密码至少需要 12 位');
      return;
    }
    if (resetPassword !== confirmPassword) {
      setError('两次输入的密码不一致');
      return;
    }
    const controller = startAction();
    try {
      await api(`/api/users/${resetUser.id}/password`, {
        method: 'POST',
        body: JSON.stringify({ password: resetPassword }),
        signal: controller.signal,
      });
      setResetUser(null);
      setResetPassword('');
      setConfirmPassword('');
      await refreshAfterWrite(controller);
    } catch (requestError: unknown) {
      if (!isAbortError(requestError)) setError(errorMessage(requestError, '密码重置失败'));
    } finally {
      if (!controller.signal.aborted) setBusy(false);
    }
  }

  async function removeUser(item: ManagedUser) {
    if (!confirm(`删除用户「${item.username}」？此操作无法撤销。`)) return;
    const controller = startAction();
    try {
      await api(`/api/users/${item.id}`, { method: 'DELETE', signal: controller.signal });
      await refreshAfterWrite(controller);
    } catch (requestError: unknown) {
      if (!isAbortError(requestError)) setError(errorMessage(requestError, '用户删除失败'));
    } finally {
      if (!controller.signal.aborted) setBusy(false);
    }
  }

  return (
    <>
      <Panel>
        <PanelTitle title="用户管理" extra={<div className="flex items-center gap-2"><UserRenewalLink disabled={busy} /><span className="text-xs text-slate-400">{total} 个账号</span></div>} />
        <form onSubmit={createUser} className="grid gap-2 lg:grid-cols-[minmax(130px,1fr)_minmax(170px,1.1fr)_110px_100px_110px_120px_minmax(180px,1fr)_auto]">
          <Field required maxLength={64} placeholder="用户名" value={username} onChange={(event) => setUsername(event.target.value)} />
          <Field required minLength={12} maxLength={256} type="password" autoComplete="new-password" placeholder="初始密码（至少 12 位）" value={password} onChange={(event) => setPassword(event.target.value)} />
          <Select value={role} onChange={(event) => setRole(event.target.value as UserRole)}>
            <option value="viewer">只读用户</option>
            <option value="operator">操作员</option>
            <option value="admin">管理员</option>
          </Select>
          <Select value={plan} onChange={(event) => setPlan(event.target.value as UserPlan)}>
            <option value="trial">试用</option>
            <option value="member">会员</option>
          </Select>
          <Select value={role === 'admin' || createAiAccess ? 'enabled' : 'disabled'} disabled={role === 'admin'} onChange={(event) => setCreateAiAccess(event.target.value === 'enabled')}>
            <option value="disabled">不支持 AI</option>
            <option value="enabled">支持 AI</option>
          </Select>
          <Select
            title={plan === 'member' || role !== 'viewer' ? '会员与管理员、操作员不受 SRC 限制' : '可查看几个 SRC 厂商的资产'}
            disabled={plan === 'member' || role !== 'viewer'}
            value={plan === 'member' || role !== 'viewer' ? '-1' : createSrcQuota}
            onChange={(event) => setCreateSrcQuota(event.target.value)}
          >
            <option value="-1">SRC 全开</option>
            <option value="1">SRC 1 个</option>
            <option value="2">SRC 2 个</option>
            <option value="3">SRC 3 个</option>
            <option value="5">SRC 5 个</option>
            <option value="10">SRC 10 个</option>
          </Select>
          <Field type="datetime-local" title="到期时间，留空表示不过期" value={expireAt} onChange={(event) => setExpireAt(event.target.value)} />
          <Btn disabled={busy} variant="primary"><Plus size={15} />创建</Btn>
        </form>

        <div className="mt-4 flex flex-wrap items-center justify-between gap-3 border-t border-slate-100 pt-4">
          <form
            className="flex min-w-0 items-center gap-2"
            onSubmit={(event) => {
              event.preventDefault();
              setPage(1);
              setSearch(query.trim());
            }}
          >
            <div className="relative min-w-0">
              <Search size={15} className="pointer-events-none absolute left-2.5 top-2 text-slate-400" />
              <Field className="w-56 pl-8" placeholder="搜索用户名" value={query} onChange={(event) => setQuery(event.target.value)} />
            </div>
            <Btn type="submit" disabled={loading}>查询</Btn>
          </form>
        </div>

        <div className="mt-3"><ErrorBanner message={error} /></div>
        {loading && items.length === 0 ? (
          <LoadingBlock label="正在加载用户…" />
        ) : items.length === 0 ? (
          <EmptyState title="没有符合条件的用户" />
        ) : (
          <div className="mt-3 overflow-x-auto rounded-md border border-slate-200">
            <table className="w-full min-w-[920px] text-sm">
              <thead className="bg-slate-50 text-left text-xs text-slate-500">
                <tr>
                  <th className="px-3 py-2.5 font-medium">用户名</th>
                  <th className="font-medium">角色</th>
                  <th className="font-medium">方案</th>
                  <th className="font-medium">到期时间</th>
                  <th className="font-medium">状态</th>
                  <th className="font-medium">AI</th>
                  <th className="font-medium">SRC</th>
                  <th className="font-medium">创建时间</th>
                  <th className="px-3 text-right font-medium">操作</th>
                </tr>
              </thead>
              <tbody>
                {items.map((item) => (
                  <tr key={item.id} className="border-t border-slate-100">
                    <td className="px-3 py-2.5 font-medium text-slate-800">
                      {item.username}
                      {item.id === currentUser?.id && <span className="ml-2 text-[11px] font-normal text-slate-400">当前</span>}
                    </td>
                    <td>{roleLabels[item.role] || item.role}</td>
                    <td>{item.plan === 'member' ? '会员' : '试用'}</td>
                    <td className="text-xs text-slate-500">{item.expire_at ? fmtTime(item.expire_at) : '不过期'}</td>
                    <td>
                      <span className={item.enabled ? 'text-emerald-700' : 'text-slate-400'}>{item.enabled ? '启用' : '停用'}</span>
                    </td>
                    <td className={item.ai_access_enabled || item.role === 'admin' ? 'text-emerald-700' : 'text-slate-400'}>
                      {item.ai_access_enabled || item.role === 'admin' ? '支持' : '关闭'}
                    </td>
                    <td
                      className={item.src.unlimited ? 'text-xs text-slate-400' : 'text-xs text-slate-600'}
                      title={item.src.vendors.map((vendor) => vendor.name).join('、') || undefined}
                    >
                      {item.src.unlimited ? '全开' : `${item.src.vendor_ids.length}/${item.src_quota} 个`}
                      {!item.src.unlimited && item.src_quota > 0 && (
                        <span className="text-slate-400"> · 换 {item.src_swap_used}/{item.src_swap_limit}</span>
                      )}
                    </td>
                    <td className="text-xs text-slate-400">{fmtTime(item.created_at)}</td>
                    <td className="px-3 text-right whitespace-nowrap">
                      <UserRenewalLink user={item} disabled={busy} />
                      <button type="button" disabled={busy} title="编辑用户" aria-label={`编辑 ${item.username}`} className="p-1.5 text-slate-500 hover:text-accent disabled:opacity-40" onClick={() => openEditor(item)}><Pencil size={15} /></button>
                      <button type="button" disabled={busy} title="重置密码" aria-label={`重置 ${item.username} 密码`} className="p-1.5 text-slate-500 hover:text-accent disabled:opacity-40" onClick={() => openReset(item)}><KeyRound size={15} /></button>
                      <button type="button" disabled={busy || item.id === currentUser?.id} title="删除用户" aria-label={`删除 ${item.username}`} className="p-1.5 text-slate-400 hover:text-rose-600 disabled:opacity-30" onClick={() => void removeUser(item)}><Trash2 size={15} /></button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        <div className="mt-3">
          <Pager disabled={loading || busy} page={page} size={size} total={total} onPage={setPage} onSize={(nextSize) => { setSize(nextSize); setPage(1); }} />
        </div>
      </Panel>

      <Panel>
        <PanelTitle title="最近审计" extra={<span className="text-xs text-slate-400">用户与账号操作</span>} />
        {auditItems.length === 0 ? (
          <EmptyState title="还没有审计记录" />
        ) : (
          <div className="overflow-x-auto rounded-md border border-slate-200">
            <table className="w-full min-w-[600px] text-sm">
              <thead className="bg-slate-50 text-left text-xs text-slate-500">
                <tr>
                  <th className="px-3 py-2.5 font-medium">操作者</th>
                  <th className="font-medium">动作</th>
                  <th className="font-medium">目标</th>
                  <th className="px-3 font-medium">时间</th>
                </tr>
              </thead>
              <tbody>
                {auditItems.map((item) => (
                  <tr key={item.id} className="border-t border-slate-100">
                    <td className="px-3 py-2.5">{item.actor_username || '系统'}</td>
                    <td>{actionLabels[item.action] || item.action}</td>
                    <td className="font-mono text-xs text-slate-500">{item.target_type}{item.target_id ? ` #${item.target_id}` : ''}</td>
                    <td className="px-3 text-xs text-slate-400">{fmtTime(item.created_at)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        {auditTotal > auditSize && (
          <div className="mt-3">
            <Pager disabled={busy} page={auditPage} size={auditSize} total={auditTotal} onPage={setAuditPage} onSize={(nextSize) => { setAuditSize(nextSize); setAuditPage(1); }} />
          </div>
        )}
      </Panel>

      {editor && (
        <Modal title={`编辑用户 · ${editor.user.username}`} onClose={() => !busy && setEditor(null)}>
          <form onSubmit={saveUser} className="space-y-4">
            <ErrorBanner message={error} />
            <div className="grid gap-3 sm:grid-cols-2">
              <label className="space-y-1 text-xs text-slate-500">角色
                <Select className="w-full" value={editor.role} onChange={(event) => setEditor({ ...editor, role: event.target.value as UserRole })}>
                  <option value="viewer">只读用户</option>
                  <option value="operator">操作员</option>
                  <option value="admin">管理员</option>
                </Select>
              </label>
              <label className="space-y-1 text-xs text-slate-500">方案
                <Select className="w-full" value={editor.plan} onChange={(event) => setEditor({ ...editor, plan: event.target.value as UserPlan })}>
                  <option value="trial">试用</option>
                  <option value="member">会员</option>
                </Select>
              </label>
              <label className="space-y-1 text-xs text-slate-500 sm:col-span-2">到期时间
                <Field className="w-full" type="datetime-local" value={editor.expireAt} onChange={(event) => setEditor({ ...editor, expireAt: event.target.value })} />
              </label>
            </div>
            <label className="flex items-center gap-2 text-sm text-slate-700">
              <input type="checkbox" checked={editor.enabled} disabled={editor.user.id === currentUser?.id} onChange={(event) => setEditor({ ...editor, enabled: event.target.checked })} />
              账号启用
            </label>
            <label className="flex items-center gap-2 text-sm text-slate-700">
              <input type="checkbox" checked={editor.aiAccessEnabled || editor.role === 'admin'} disabled={editor.role === 'admin'} onChange={(event) => setEditor({ ...editor, aiAccessEnabled: event.target.checked })} />
              支持 AI 接口
            </label>

            <div className="space-y-3 border-t border-slate-100 pt-4">
              <div className="flex items-center justify-between gap-3">
                <div className="text-xs font-medium text-slate-700">SRC 可见范围</div>
                <span className="text-xs text-slate-400">
                  已选 {editor.user.src.vendor_ids.length} 个 · 已用替换 {editor.user.src_swap_used}/{editor.user.src_swap_limit} 次
                </span>
              </div>
              {editor.role !== 'viewer' || editor.plan === 'member' ? (
                <p className="text-xs leading-5 text-slate-500">
                  管理员、操作员与会员账号不受 SRC 限制，下面的设置要等账号变成「只读用户 + 试用」后才生效。
                </p>
              ) : (
                <p className="text-xs leading-5 text-slate-500">
                  试用账号只能查看自己挑选的 SRC 厂商的资产，挑选由用户自己在「设置 → 我的 SRC」完成。
                </p>
              )}
              <div className="grid gap-3 sm:grid-cols-3">
                <label className="space-y-1 text-xs text-slate-500">范围
                  <Select className="w-full" value={editor.srcUnlimited ? 'unlimited' : 'limited'} onChange={(event) => setEditor({ ...editor, srcUnlimited: event.target.value === 'unlimited' })}>
                    <option value="limited">限定个数</option>
                    <option value="unlimited">全开</option>
                  </Select>
                </label>
                <label className="space-y-1 text-xs text-slate-500">可选个数
                  <Field className="w-full" type="number" min={0} max={1000} disabled={editor.srcUnlimited} placeholder={editor.srcUnlimited ? '不限' : ''} value={editor.srcUnlimited ? '' : editor.srcQuota} onChange={(event) => setEditor({ ...editor, srcQuota: event.target.value })} />
                </label>
                <label className="space-y-1 text-xs text-slate-500">可替换次数
                  <Field className="w-full" type="number" min={0} max={1000} disabled={editor.srcUnlimited} value={editor.srcSwapLimit} onChange={(event) => setEditor({ ...editor, srcSwapLimit: event.target.value })} />
                </label>
              </div>
              {editor.user.src.vendors.length > 0 && (
                <div className="flex flex-wrap items-center gap-1.5 text-xs text-slate-600">
                  <span className="text-slate-400">当前已选：</span>
                  {editor.user.src.vendors.map((vendor) => (
                    <span key={vendor.id} className="rounded bg-slate-100 px-2 py-0.5">{vendor.name}</span>
                  ))}
                </div>
              )}
              {editor.user.src_swap_used > 0 && (
                <label className="flex items-center gap-2 text-sm text-slate-700">
                  <input type="checkbox" checked={editor.srcSwapReset} onChange={(event) => setEditor({ ...editor, srcSwapReset: event.target.checked })} />
                  把已用替换次数清零（再给一轮机会）
                </label>
              )}
            </div>

            <div className="flex justify-end gap-2 border-t border-slate-100 pt-4">
              <Btn type="button" disabled={busy} onClick={() => setEditor(null)}>取消</Btn>
              <Btn disabled={busy} variant="primary">{busy ? '保存中…' : '保存'}</Btn>
            </div>
          </form>
        </Modal>
      )}

      {resetUser && (
        <Modal title={`重置密码 · ${resetUser.username}`} onClose={() => !busy && setResetUser(null)}>
          <form onSubmit={submitReset} className="space-y-3">
            <ErrorBanner message={error} />
            <Field className="w-full" required minLength={12} maxLength={256} type="password" autoComplete="new-password" placeholder="新密码（至少 12 位）" value={resetPassword} onChange={(event) => setResetPassword(event.target.value)} />
            <Field className="w-full" required minLength={12} maxLength={256} type="password" autoComplete="new-password" placeholder="再次输入新密码" value={confirmPassword} onChange={(event) => setConfirmPassword(event.target.value)} />
            <div className="flex justify-end gap-2 border-t border-slate-100 pt-4">
              <Btn type="button" disabled={busy} onClick={() => setResetUser(null)}>取消</Btn>
              <Btn disabled={busy} variant="primary">{busy ? '重置中…' : '重置密码'}</Btn>
            </div>
          </form>
        </Modal>
      )}
    </>
  );
}
