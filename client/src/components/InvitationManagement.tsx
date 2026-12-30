import { useEffect, useRef, useState, type FormEvent } from 'react';
import { Copy, Plus, Search, Trash2 } from 'lucide-react';
import { api, errorMessage, isAbortError, qs } from '../api';
import { fmtTime } from '../lib';
import { Pager } from './Pager';
import { Btn, EmptyState, ErrorBanner, Field, LoadingBlock, Panel, PanelTitle, Select } from './ui';

type InviteRole = 'operator' | 'viewer';
type InvitePlan = 'trial' | 'member';
type InviteStatus = 'active' | 'disabled' | 'expired' | 'exhausted';

interface Invitation {
  id: number;
  code_hint: string;
  name: string;
  role: InviteRole;
  plan: InvitePlan;
  account_days: number | null;
  max_uses: number;
  used_count: number;
  remaining_uses: number;
  enabled: boolean;
  ai_access_enabled: boolean;
  /** 用这个码注册的账号最多同时挑几个 SRC，-1 = 全开 */
  src_quota: number;
  src_swap_limit: number;
  status: InviteStatus;
  expires_at: string | null;
  created_at: string;
  last_used_at: string | null;
}

/** 列表里那一小段 SRC 说明。 */
function srcQuotaLabel(quota: number): string {
  if (quota < 0) return 'SRC 全开';
  if (quota === 0) return 'SRC 禁用';
  return `SRC ${quota} 个`;
}

interface InvitePage {
  items: Invitation[];
  total: number;
  page: number;
  size: number;
}

const statusLabels: Record<InviteStatus, string> = {
  active: '可使用',
  disabled: '已停用',
  expired: '已过期',
  exhausted: '已用完',
};

function localDate(days = 7): string {
  const date = new Date(Date.now() + days * 86_400_000);
  const local = new Date(date.getTime() - date.getTimezoneOffset() * 60_000);
  return local.toISOString().slice(0, 16);
}

function isoDate(value: string): string | null {
  if (!value) return null;
  const date = new Date(value);
  return Number.isFinite(date.getTime()) ? date.toISOString() : null;
}

function InviteRow({
  item,
  busy,
  onToggle,
  onToggleAi,
  onDelete,
}: {
  item: Invitation;
  busy: boolean;
  onToggle: (item: Invitation) => void;
  onToggleAi: (item: Invitation) => void;
  onDelete: (item: Invitation) => void;
}) {
  return (
    <div className="grid gap-2 border-t border-slate-100 px-3 py-3 first:border-t-0 md:hidden">
      <div className="flex items-start justify-between gap-3">
        <div className="min-w-0">
          <div className="truncate text-sm font-medium text-slate-800">{item.name || `邀请码 #${item.id}`}</div>
          <code className="text-xs text-slate-400">{item.code_hint}</code>
        </div>
        <span className={item.status === 'active' ? 'text-xs text-emerald-700' : 'text-xs text-slate-500'}>{statusLabels[item.status]}</span>
      </div>
      <div className="grid grid-cols-2 gap-2 text-xs text-slate-500">
        <span>{item.role === 'operator' ? '操作员' : '只读用户'} · {item.plan === 'member' ? '会员' : '试用'} · {item.ai_access_enabled ? '支持 AI' : '无 AI'}{item.plan === 'trial' ? ` · ${srcQuotaLabel(item.src_quota)}` : ''}</span>
        <span className="text-right">{item.used_count}/{item.max_uses} 次</span>
        <span>邀请码到期：{item.expires_at ? fmtTime(item.expires_at) : '不过期'}</span>
        <span className="text-right">创建：{fmtTime(item.created_at)}</span>
      </div>
      <div className="flex justify-end gap-3 text-xs">
        <button type="button" disabled={busy} className="text-accent disabled:text-slate-300" onClick={() => onToggleAi(item)}>{item.ai_access_enabled ? '批量关闭 AI' : '批量支持 AI'}</button>
        <button type="button" disabled={busy || item.status === 'expired' || item.status === 'exhausted'} className="text-accent disabled:text-slate-300" onClick={() => onToggle(item)}>{item.enabled ? '停用' : '启用'}</button>
        {item.used_count === 0 && <button type="button" disabled={busy} className="text-rose-600 disabled:opacity-40" onClick={() => onDelete(item)}>删除</button>}
      </div>
    </div>
  );
}

export default function InvitationManagement() {
  const [items, setItems] = useState<Invitation[]>([]);
  const [total, setTotal] = useState(0);
  const [page, setPage] = useState(1);
  const [size, setSize] = useState(10);
  const [query, setQuery] = useState('');
  const [search, setSearch] = useState('');
  const [name, setName] = useState('');
  const [role, setRole] = useState<InviteRole>('viewer');
  const [plan, setPlan] = useState<InvitePlan>('trial');
  const [aiAccess, setAiAccess] = useState(false);
  const [srcUnlimited, setSrcUnlimited] = useState(false);
  const [srcQuota, setSrcQuota] = useState('2');
  const [srcSwapLimit, setSrcSwapLimit] = useState('3');
  const [accountDays, setAccountDays] = useState('7');
  const [maxUses, setMaxUses] = useState('1');
  const [expiresAt, setExpiresAt] = useState(() => localDate(7));
  const [createdCode, setCreatedCode] = useState('');
  const [copied, setCopied] = useState('');
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const loadRequest = useRef<AbortController | null>(null);
  const actionRequest = useRef<AbortController | null>(null);

  async function load() {
    loadRequest.current?.abort();
    const controller = new AbortController();
    loadRequest.current = controller;
    setLoading(true);
    setError('');
    try {
      const result = await api<InvitePage>(`/api/invites${qs({ page, size, q: search })}`, { signal: controller.signal });
      setItems(Array.isArray(result.items) ? result.items : []);
      setTotal(result.total || 0);
    } catch (requestError: unknown) {
      if (!isAbortError(requestError)) setError(errorMessage(requestError, '邀请码列表加载失败'));
    } finally {
      if (!controller.signal.aborted) setLoading(false);
    }
  }

  useEffect(() => {
    void load();
    return () => loadRequest.current?.abort();
  }, [page, size, search]);

  useEffect(() => () => actionRequest.current?.abort(), []);

  function startAction() {
    actionRequest.current?.abort();
    const controller = new AbortController();
    actionRequest.current = controller;
    setBusy(true);
    setError('');
    return controller;
  }

  async function create(event: FormEvent) {
    event.preventDefault();
    const uses = Number(maxUses);
    const days = accountDays.trim() ? Number(accountDays) : null;
    if (!Number.isInteger(uses) || uses < 1 || uses > 1000) {
      setError('使用次数必须是 1 到 1000 的整数');
      return;
    }
    if (days !== null && (!Number.isInteger(days) || days < 1 || days > 3650)) {
      setError('账号有效天数必须是 1 到 3650 的整数');
      return;
    }
    // 会员本来就不受 SRC 限制，存 -1 而不是存一个「看不见但降级成试用后会突然生效」的数。
    const quota = plan === 'member' || srcUnlimited ? -1 : Number(srcQuota);
    const swapLimit = Number(srcSwapLimit);
    if (!Number.isInteger(quota) || quota < -1 || quota > 1000) {
      setError('SRC 额度必须是 0 到 1000 的整数');
      return;
    }
    if (!Number.isInteger(swapLimit) || swapLimit < 0 || swapLimit > 1000) {
      setError('可替换次数必须是 0 到 1000 的整数');
      return;
    }
    const controller = startAction();
    try {
      const result = await api<{ code: string; invite: Invitation }>('/api/invites', {
        method: 'POST',
        body: JSON.stringify({
          name: name.trim(), role, plan, ai_access_enabled: aiAccess, account_days: days,
          max_uses: uses, expires_at: isoDate(expiresAt),
          src_quota: quota, src_swap_limit: swapLimit,
        }),
        signal: controller.signal,
      });
      setCreatedCode(result.code);
      setCopied('');
      setName('');
      setPage(1);
      await load();
    } catch (requestError: unknown) {
      if (!isAbortError(requestError)) setError(errorMessage(requestError, '邀请码创建失败'));
    } finally {
      if (!controller.signal.aborted) setBusy(false);
    }
  }

  async function copy(value: string, label: string) {
    try {
      await navigator.clipboard.writeText(value);
      setCopied(label);
    } catch {
      setError('复制失败，请手动选择文本');
    }
  }

  async function toggle(item: Invitation) {
    const controller = startAction();
    try {
      await api(`/api/invites/${item.id}`, {
        method: 'PATCH', body: JSON.stringify({ enabled: !item.enabled }), signal: controller.signal,
      });
      await load();
    } catch (requestError: unknown) {
      if (!isAbortError(requestError)) setError(errorMessage(requestError, '邀请码状态更新失败'));
    } finally {
      if (!controller.signal.aborted) setBusy(false);
    }
  }

  async function toggleAi(item: Invitation) {
    const nextEnabled = !item.ai_access_enabled;
    if (item.used_count > 0 && !confirm(
      `${nextEnabled ? '开启' : '关闭'}邀请码「${item.name || `#${item.id}`}」的 AI 权限，并同时应用到 ${item.used_count} 个已注册账号？`,
    )) return;
    const controller = startAction();
    try {
      await api(`/api/invites/${item.id}`, {
        method: 'PATCH',
        body: JSON.stringify({
          ai_access_enabled: nextEnabled,
          apply_existing_users: true,
        }),
        signal: controller.signal,
      });
      await load();
    } catch (requestError: unknown) {
      if (!isAbortError(requestError)) setError(errorMessage(requestError, 'AI 授权更新失败'));
    } finally {
      if (!controller.signal.aborted) setBusy(false);
    }
  }

  async function remove(item: Invitation) {
    if (!confirm(`删除邀请码「${item.name || `#${item.id}`}」？`)) return;
    const controller = startAction();
    try {
      await api(`/api/invites/${item.id}`, { method: 'DELETE', signal: controller.signal });
      await load();
    } catch (requestError: unknown) {
      if (!isAbortError(requestError)) setError(errorMessage(requestError, '邀请码删除失败'));
    } finally {
      if (!controller.signal.aborted) setBusy(false);
    }
  }

  const registrationLink = createdCode
    ? `${location.origin}/register#code=${encodeURIComponent(createdCode)}`
    : '';

  return (
    <Panel>
      <PanelTitle title="邀请码" extra={<span className="text-xs text-slate-400">{total} 个</span>} />
      <form onSubmit={create} className="grid gap-2 sm:grid-cols-2 lg:grid-cols-7">
        <label className="text-xs text-slate-500 lg:col-span-2">名称
          <Field className="mt-1 w-full" placeholder="如 内测成员" maxLength={100} value={name} onChange={(event) => setName(event.target.value)} />
        </label>
        <label className="text-xs text-slate-500">注册角色
          <Select className="mt-1 w-full" value={role} onChange={(event) => setRole(event.target.value as InviteRole)}>
            <option value="viewer">只读用户</option>
            <option value="operator">操作员</option>
          </Select>
        </label>
        <label className="text-xs text-slate-500">账号方案
          <Select className="mt-1 w-full" value={plan} onChange={(event) => {
            const next = event.target.value as InvitePlan;
            setPlan(next);
            if (next === 'member') setAccountDays('');
            else if (!accountDays) setAccountDays('7');
          }}>
            <option value="trial">试用</option>
            <option value="member">会员</option>
          </Select>
        </label>
        <label className="text-xs text-slate-500">AI 接口
          <Select className="mt-1 w-full" value={aiAccess ? 'enabled' : 'disabled'} onChange={(event) => setAiAccess(event.target.value === 'enabled')}>
            <option value="disabled">不支持 AI</option>
            <option value="enabled">支持 AI</option>
          </Select>
        </label>
        <label className="text-xs text-slate-500">账号天数
          <Field className="mt-1 w-full" type="number" min={1} max={3650} title="注册后账号有效天数，留空表示不过期" placeholder="不过期" value={accountDays} onChange={(event) => setAccountDays(event.target.value)} />
        </label>
        <label className="text-xs text-slate-500">可用次数
          <Field className="mt-1 w-full" type="number" min={1} max={1000} title="邀请码最大使用次数" value={maxUses} onChange={(event) => setMaxUses(event.target.value)} />
        </label>
        <label className="text-xs text-slate-500">SRC 范围
          <Select className="mt-1 w-full" disabled={plan === 'member'} title={plan === 'member' ? '会员不受 SRC 限制' : '试用账号能看多少个 SRC 厂商的资产'} value={plan === 'member' || srcUnlimited ? 'unlimited' : 'limited'} onChange={(event) => setSrcUnlimited(event.target.value === 'unlimited')}>
            <option value="limited">限定个数</option>
            <option value="unlimited">全开</option>
          </Select>
        </label>
        <label className="text-xs text-slate-500">SRC 个数
          <Field className="mt-1 w-full" type="number" min={0} max={1000} disabled={plan === 'member' || srcUnlimited} title="注册后最多能同时选几个 SRC 厂商" value={plan === 'member' || srcUnlimited ? '' : srcQuota} placeholder={plan === 'member' || srcUnlimited ? '不限' : ''} onChange={(event) => setSrcQuota(event.target.value)} />
        </label>
        <label className="text-xs text-slate-500">可替换次数
          <Field className="mt-1 w-full" type="number" min={0} max={1000} disabled={plan === 'member' || srcUnlimited} title="选定后还能换掉几个 SRC" value={srcSwapLimit} onChange={(event) => setSrcSwapLimit(event.target.value)} />
        </label>
        <label className="text-xs text-slate-500 sm:col-span-2 lg:col-span-2">邀请码到期时间
          <Field className="mt-1 w-full" type="datetime-local" title="留空表示邀请码不过期" value={expiresAt} onChange={(event) => setExpiresAt(event.target.value)} />
        </label>
        <div className="flex items-end lg:col-span-2">
          <Btn className="w-full sm:w-auto" disabled={busy} variant="primary"><Plus size={15} />{busy ? '生成中…' : '生成邀请码'}</Btn>
        </div>
      </form>

      {createdCode && (
        <div className="mt-4 border-y border-emerald-200 bg-emerald-50 px-3 py-3 text-xs text-emerald-900">
          <div className="font-medium">新邀请码仅显示一次</div>
          <div className="mt-2 flex items-start gap-2">
            <code className="min-w-0 flex-1 break-all">{createdCode}</code>
            <button type="button" title="复制邀请码" aria-label="复制邀请码" className="shrink-0 p-1 text-emerald-800" onClick={() => void copy(createdCode, '邀请码已复制')}><Copy size={15} /></button>
          </div>
          <div className="mt-2 flex items-start gap-2 border-t border-emerald-200 pt-2">
            <code className="min-w-0 flex-1 break-all">{registrationLink}</code>
            <button type="button" title="复制注册链接" aria-label="复制注册链接" className="shrink-0 p-1 text-emerald-800" onClick={() => void copy(registrationLink, '注册链接已复制')}><Copy size={15} /></button>
          </div>
          {copied && <div className="mt-2 text-emerald-700">{copied}</div>}
        </div>
      )}

      <div className="mt-4 flex flex-wrap items-center justify-between gap-3 border-t border-slate-100 pt-4">
        <form className="flex min-w-0 items-center gap-2" onSubmit={(event) => { event.preventDefault(); setPage(1); setSearch(query.trim()); }}>
          <div className="relative min-w-0">
            <Search size={15} className="pointer-events-none absolute left-2.5 top-2 text-slate-400" />
            <Field className="w-full pl-8 sm:w-56" placeholder="搜索名称或提示" value={query} onChange={(event) => setQuery(event.target.value)} />
          </div>
          <Btn type="submit" disabled={loading}>查询</Btn>
        </form>
      </div>
      <div className="mt-3"><ErrorBanner message={error} /></div>

      {loading && items.length === 0 ? (
        <LoadingBlock label="正在加载邀请码…" />
      ) : items.length === 0 ? (
        <EmptyState title="还没有邀请码" desc="生成后将邀请码或注册链接发送给需要注册的用户。" />
      ) : (
        <>
          <div className="mt-3 overflow-hidden rounded-md border border-slate-200 md:hidden">
            {items.map((item) => <InviteRow key={item.id} item={item} busy={busy} onToggle={(value) => void toggle(value)} onToggleAi={(value) => void toggleAi(value)} onDelete={(value) => void remove(value)} />)}
          </div>
          <div className="mt-3 hidden overflow-x-auto rounded-md border border-slate-200 md:block">
            <table className="w-full min-w-[820px] text-sm">
              <thead className="bg-slate-50 text-left text-xs text-slate-500">
                <tr><th className="px-3 py-2.5 font-medium">名称</th><th className="font-medium">权限</th><th className="font-medium">使用</th><th className="font-medium">邀请码到期</th><th className="font-medium">状态</th><th className="font-medium">最近使用</th><th className="px-3 text-right font-medium">操作</th></tr>
              </thead>
              <tbody>
                {items.map((item) => (
                  <tr key={item.id} className="border-t border-slate-100">
                    <td className="px-3 py-2.5"><div className="font-medium text-slate-800">{item.name || `邀请码 #${item.id}`}</div><code className="text-xs text-slate-400">{item.code_hint}</code></td>
                    <td>
                      {item.role === 'operator' ? '操作员' : '只读用户'} · {item.plan === 'member' ? '会员' : `试用${item.account_days ? ` ${item.account_days} 天` : ''}`} · {item.ai_access_enabled ? '支持 AI' : '无 AI'}
                      {item.plan === 'trial' && (
                        <span className="text-xs text-slate-500"> · {srcQuotaLabel(item.src_quota)}{item.src_quota > 0 ? `／可换 ${item.src_swap_limit} 次` : ''}</span>
                      )}
                    </td>
                    <td>{item.used_count}/{item.max_uses}</td>
                    <td className="text-xs text-slate-500">{item.expires_at ? fmtTime(item.expires_at) : '不过期'}</td>
                    <td className={item.status === 'active' ? 'text-emerald-700' : 'text-slate-500'}>{statusLabels[item.status]}</td>
                    <td className="text-xs text-slate-400">{item.last_used_at ? fmtTime(item.last_used_at) : '-'}</td>
                    <td className="px-3 text-right whitespace-nowrap">
                      <button type="button" disabled={busy} className="px-2 text-xs text-accent disabled:text-slate-300" onClick={() => void toggleAi(item)}>{item.ai_access_enabled ? '批量关闭 AI' : '批量支持 AI'}</button>
                      <button type="button" disabled={busy || item.status === 'expired' || item.status === 'exhausted'} className="px-2 text-xs text-accent disabled:text-slate-300" onClick={() => void toggle(item)}>{item.enabled ? '停用' : '启用'}</button>
                      {item.used_count === 0 && <button type="button" disabled={busy} title="删除邀请码" aria-label={`删除 ${item.name || item.id}`} className="p-1.5 text-slate-400 hover:text-rose-600 disabled:opacity-40" onClick={() => void remove(item)}><Trash2 size={15} /></button>}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </>
      )}
      <div className="mt-3"><Pager disabled={loading || busy} page={page} size={size} total={total} onPage={setPage} onSize={(next) => { setSize(next); setPage(1); }} /></div>
    </Panel>
  );
}
