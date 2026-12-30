import { useEffect, useRef, useState, type FormEvent } from 'react';
import { Bot, Copy, Power, Trash2 } from 'lucide-react';
import { api, errorMessage, isAbortError } from '../api';
import { fmtTime } from '../lib';
import type { AiApiScope, AiApiToken } from '../types';
import { useAuth } from '../auth';
import { Btn, EmptyState, ErrorBanner, Field, LoadingBlock, Panel, PanelTitle, Select } from './ui';
import AiApiUsage from './AiApiUsage';
import { loadAiTokenUsers, type EligibleUser } from '../aiTokenUsers';
import { AiTokenUserSelect } from './AiTokenUserSelect';

const scopeLabels: Record<AiApiScope, string> = {
  'assets:read': '资产',
  'metadata:read': '项目元数据',
  'intelligence:read': '路径与 JS 情报',
  'assets:raw': '原始数据',
};

const defaultScopes: AiApiScope[] = ['assets:read', 'metadata:read', 'intelligence:read'];

export default function AiApiTokenManagement() {
  const { user } = useAuth();
  const isAdmin = user?.role === 'admin';
  const [tokens, setTokens] = useState<AiApiToken[]>([]);
  const [users, setUsers] = useState<EligibleUser[]>([]);
  const [name, setName] = useState('');
  const [userId, setUserId] = useState('');
  const [expiresInDays, setExpiresInDays] = useState('90');
  const [scopes, setScopes] = useState<AiApiScope[]>(defaultScopes);
  const [created, setCreated] = useState('');
  const [copied, setCopied] = useState('');
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const loadRequest = useRef<AbortController | null>(null);
  const actionRequest = useRef<AbortController | null>(null);
  const apiBase = `${location.origin}/api/ai/v1`;
  // 托管 MCP 不在 REST 的 /api/ai/v1 下，是平级的独立端点，显式给出别从 apiBase 推。
  const mcpUrl = `${location.origin}/api/mcp`;
  const tokenApiBase = isAdmin ? '/api/ai/tokens' : '/api/me/ai-tokens';

  async function load() {
    loadRequest.current?.abort();
    const controller = new AbortController();
    loadRequest.current = controller;
    setLoading(true);
    setError('');
    try {
      const [tokenResult, userResult] = await Promise.all([
        api<{ tokens: AiApiToken[] }>(tokenApiBase, { signal: controller.signal }),
        isAdmin
          ? loadAiTokenUsers(api, controller.signal)
          : Promise.resolve({ items: [], total: 0, page: 1, size: 100 }),
      ]);
      const nextTokens = Array.isArray(tokenResult.tokens) ? tokenResult.tokens : [];
      const nextUsers = (Array.isArray(userResult.items) ? userResult.items : []).filter((item) => (
        (!item.expire_at || Date.parse(item.expire_at) > Date.now())
        && (item.role === 'admin' || item.ai_access_enabled)
      ));
      setTokens(nextTokens);
      setUsers(nextUsers);
      setUserId((current) => current || (isAdmin
        ? (nextUsers[0] ? String(nextUsers[0].id) : '')
        : (user ? String(user.id) : '')));
    } catch (requestError: unknown) {
      if (!isAbortError(requestError)) setError(errorMessage(requestError, 'AI Token 加载失败'));
    } finally {
      if (!controller.signal.aborted) setLoading(false);
    }
  }

  useEffect(() => {
    void load();
    return () => loadRequest.current?.abort();
  }, [isAdmin, user?.id]);

  useEffect(() => () => actionRequest.current?.abort(), []);

  function toggleScope(scope: AiApiScope) {
    setScopes((current) => {
      if (current.includes(scope)) {
        const next = current.filter((item) => item !== scope);
        return scope === 'assets:read' ? next.filter((item) => item !== 'assets:raw') : next;
      }
      const next = [...current, scope];
      return scope === 'assets:raw' && !next.includes('assets:read')
        ? ['assets:read', ...next]
        : next;
    });
  }

  function startAction() {
    actionRequest.current?.abort();
    const controller = new AbortController();
    actionRequest.current = controller;
    setBusy(true);
    setError('');
    return controller;
  }

  async function createToken(event: FormEvent) {
    event.preventDefault();
    const cleanName = name.trim();
    if (!cleanName || (isAdmin && !userId) || scopes.length === 0) {
      setError('请填写名称、选择用户和至少一个权限');
      return;
    }
    const controller = startAction();
    try {
      const result = await api<{ token: string; item: AiApiToken }>(tokenApiBase, {
        method: 'POST',
        body: JSON.stringify({
          name: cleanName,
          ...(isAdmin ? { user_id: Number(userId) } : {}),
          scopes,
          expires_in_days: Number(expiresInDays),
        }),
        signal: controller.signal,
      });
      setCreated(result.token);
      setCopied('');
      setTokens((current) => [result.item, ...current]);
      setName('');
    } catch (requestError: unknown) {
      if (!isAbortError(requestError)) setError(errorMessage(requestError, 'AI Token 创建失败'));
    } finally {
      if (!controller.signal.aborted) setBusy(false);
    }
  }

  async function toggleToken(item: AiApiToken) {
    const controller = startAction();
    try {
      const result = await api<{ item: AiApiToken }>(`${tokenApiBase}/${item.id}`, {
        method: 'PATCH',
        body: JSON.stringify({ enabled: !item.enabled }),
        signal: controller.signal,
      });
      setTokens((current) => current.map((token) => (
        token.id === item.id ? result.item : token
      )));
    } catch (requestError: unknown) {
      if (!isAbortError(requestError)) setError(errorMessage(requestError, 'AI Token 状态更新失败'));
    } finally {
      if (!controller.signal.aborted) setBusy(false);
    }
  }

  async function removeToken(item: AiApiToken) {
    if (!confirm(`撤销 AI Token「${item.name}」？`)) return;
    const controller = startAction();
    try {
      await api(`${tokenApiBase}/${item.id}`, {
        method: 'DELETE',
        signal: controller.signal,
      });
      setTokens((current) => current.filter((token) => token.id !== item.id));
    } catch (requestError: unknown) {
      if (!isAbortError(requestError)) setError(errorMessage(requestError, 'AI Token 撤销失败'));
    } finally {
      if (!controller.signal.aborted) setBusy(false);
    }
  }

  async function copyText(value: string, marker: string) {
    try {
      await navigator.clipboard.writeText(value);
      setCopied(marker);
      window.setTimeout(() => setCopied((current) => current === marker ? '' : current), 1600);
    } catch {
      setError('复制失败，请手动选择');
    }
  }

  return (
    <Panel>
      <PanelTitle
        title={isAdmin ? 'AI API 授权' : 'AI API'}
        extra={<div className="flex items-center gap-2"><span className="inline-flex items-center gap-1 text-xs text-slate-400"><Bot size={14} />{isAdmin ? '统一管理' : '已授权'}</span><Btn type="button" disabled={loading} onClick={() => void load()}>刷新 Token</Btn></div>}
      />

      <div className="mb-4 flex min-w-0 items-center gap-2 rounded-md border border-slate-200 bg-slate-50 px-3 py-2">
        <code className="min-w-0 flex-1 truncate text-xs text-slate-600">{apiBase}</code>
        <button
          type="button"
          title="复制 API 地址"
          aria-label="复制 AI API 地址"
          className="p-1 text-slate-400 hover:text-accent"
          onClick={() => void copyText(apiBase, 'base')}
        >
          <Copy size={15} />
        </button>
        {copied === 'base' && <span className="text-xs text-emerald-600">已复制</span>}
      </div>

      <form onSubmit={createToken} className="space-y-3">
        <div className="grid gap-2 lg:grid-cols-[minmax(160px,1fr)_minmax(140px,1fr)_120px_auto]">
          <Field required maxLength={100} placeholder="Token 名称" value={name} onChange={(event) => setName(event.target.value)} />
          {isAdmin ? (
            <AiTokenUserSelect required value={userId} onChange={setUserId}>
              {users.length === 0 && <option value="">没有可授权用户</option>}
              {users.map((item) => <option key={item.id} value={item.id}>{item.username} · {item.role}</option>)}
            </AiTokenUserSelect>
          ) : (
            <div className="rounded-md border border-slate-200 bg-slate-50 px-3 py-1.5 text-sm text-slate-600">
              {user?.username}
            </div>
          )}
          <Select value={expiresInDays} onChange={(event) => setExpiresInDays(event.target.value)}>
            <option value="30">30 天</option>
            <option value="90">90 天</option>
            {isAdmin && <option value="180">180 天</option>}
            {isAdmin && <option value="365">365 天</option>}
          </Select>
          <Btn disabled={busy || (isAdmin && users.length === 0)} variant="primary">生成 Token</Btn>
        </div>
        <div className="flex flex-wrap gap-x-5 gap-y-2">
          {(Object.keys(scopeLabels) as AiApiScope[])
            .filter((scope) => isAdmin || scope !== 'assets:raw')
            .map((scope) => (
            <label key={scope} className="flex items-center gap-2 text-xs text-slate-600">
              <input
                type="checkbox"
                checked={scopes.includes(scope)}
                onChange={() => toggleScope(scope)}
              />
              {scopeLabels[scope]}
            </label>
            ))}
        </div>
      </form>

      {created && (
        <div className="mt-4 rounded-md border border-emerald-200 bg-emerald-50 p-3">
          <div className="mb-1 text-xs font-medium text-emerald-800">新 Token（只显示一次）</div>
          <div className="flex min-w-0 items-center gap-2">
            <code className="min-w-0 flex-1 break-all text-xs text-emerald-800">{created}</code>
            <button
              type="button"
              title="复制 Token"
              aria-label="复制新 AI Token"
              className="p-1 text-emerald-700 hover:text-emerald-900"
              onClick={() => void copyText(created, 'token')}
            >
              <Copy size={16} />
            </button>
            {copied === 'token' && <span className="text-xs text-emerald-700">已复制</span>}
          </div>
        </div>
      )}

      <div className="mt-3"><ErrorBanner message={error} /></div>
      {loading && tokens.length === 0 ? (
        <LoadingBlock label="正在加载 AI Token…" />
      ) : tokens.length === 0 ? (
        <EmptyState title="还没有 AI Token" />
      ) : (
        <div className="mt-4 overflow-x-auto rounded-md border border-slate-200">
          <table className="w-full min-w-[900px] text-sm">
            <thead className="bg-slate-50 text-left text-xs text-slate-500">
              <tr>
                <th className="px-3 py-2.5 font-medium">名称</th>
                <th className="font-medium">绑定用户</th>
                <th className="font-medium">权限</th>
                <th className="font-medium">有效期</th>
                <th className="font-medium">API 调用</th>
                <th className="font-medium">MCP 调用</th>
                <th className="font-medium">最近使用</th>
                <th className="font-medium">状态</th>
                <th className="px-3 text-right font-medium">操作</th>
              </tr>
            </thead>
            <tbody>
              {tokens.map((item) => (
                <tr key={item.id} className="border-t border-slate-100">
                  <td className="px-3 py-2.5">
                    <div className="font-medium text-slate-800">{item.name}</div>
                    <code className="text-[11px] text-slate-400">{item.token_hint}</code>
                  </td>
                  <td>{item.username}</td>
                  <td className="max-w-[260px] text-xs text-slate-500">
                    {item.scopes.map((scope) => scopeLabels[scope]).join('、')}
                  </td>
                  <td className="text-xs text-slate-500">{fmtTime(item.expires_at)}</td>
                  <td className="text-xs tabular-nums">{(item.api_calls ?? 0).toLocaleString()}</td>
                  <td className="text-xs tabular-nums">{(item.mcp_calls ?? 0).toLocaleString()}</td>
                  <td className="text-xs text-slate-400">{fmtTime(item.last_used_at)}</td>
                  <td className={item.enabled && Date.parse(item.expires_at) > Date.now() ? 'text-emerald-700' : 'text-slate-400'}>
                    {Date.parse(item.expires_at) <= Date.now() ? '已过期' : item.enabled ? '启用' : '停用'}
                  </td>
                  <td className="px-3 text-right whitespace-nowrap">
                    <button
                      type="button"
                      disabled={busy || Date.parse(item.expires_at) <= Date.now()}
                      title={Date.parse(item.expires_at) <= Date.now() ? 'Token 已过期' : item.enabled ? '停用 Token' : '启用 Token'}
                      aria-label={`${item.enabled ? '停用' : '启用'} ${item.name}`}
                      className="p-1.5 text-slate-500 hover:text-accent disabled:opacity-40"
                      onClick={() => void toggleToken(item)}
                    >
                      <Power size={15} />
                    </button>
                    <button
                      type="button"
                      disabled={busy}
                      title="撤销 Token"
                      aria-label={`撤销 ${item.name}`}
                      className="p-1.5 text-slate-400 hover:text-rose-600 disabled:opacity-40"
                      onClick={() => void removeToken(item)}
                    >
                      <Trash2 size={15} />
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      <AiApiUsage apiBase={apiBase} mcpUrl={mcpUrl} />
    </Panel>
  );
}
