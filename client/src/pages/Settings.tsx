import { useEffect, useRef, useState, type FormEvent } from 'react';
import { api, errorMessage, isAbortError, setToken } from '../api';
import { useAuth } from '../auth';
import type { IngestToken } from '../types';
import { fmtTime } from '../lib';
import { Btn, EmptyState, ErrorBanner, Field, LoadingBlock, Panel, PanelTitle } from '../components/ui';
import UserManagement from '../components/UserManagement';
import InvitationManagement from '../components/InvitationManagement';
import AiApiTokenManagement from '../components/AiApiTokenManagement';
import AiCallStatistics from '../components/AiCallStatistics';
import SrcPicker from '../components/SrcPicker';

export default function Settings() {
  const { user } = useAuth();
  const isAdmin = user?.role === 'admin';
  const [tokens, setTokens] = useState<IngestToken[]>([]);
  const [name, setName] = useState('');
  const [source, setSource] = useState('ghost');
  const [created, setCreated] = useState<string | null>(null);
  const [err, setErr] = useState('');
  const [op, setOp] = useState('');
  const [np, setNp] = useState('');
  const [msg, setMsg] = useState('');
  const [loading, setLoading] = useState(true);
  const [creating, setCreating] = useState(false);
  const [togglingId, setTogglingId] = useState<number | null>(null);
  const [changingPassword, setChangingPassword] = useState(false);
  const loadRequest = useRef<AbortController | null>(null);
  const actions = useRef(new Set<AbortController>());

  async function load() {
    loadRequest.current?.abort();
    const controller = new AbortController();
    loadRequest.current = controller;
    setLoading(true);
    setErr('');
    try {
      const result = await api<{ tokens: IngestToken[] }>('/api/tokens', { signal: controller.signal });
      setTokens(Array.isArray(result.tokens) ? result.tokens : []);
    } catch (error: unknown) {
      if (!isAbortError(error)) setErr(errorMessage(error, 'Token 列表加载失败'));
    } finally {
      if (!controller.signal.aborted) setLoading(false);
    }
  }
  useEffect(() => {
    if (!isAdmin) {
      setLoading(false);
      return;
    }
    void load();
    return () => loadRequest.current?.abort();
  }, [isAdmin]);

  useEffect(() => () => {
    actions.current.forEach((controller) => controller.abort());
  }, []);

  function startAction() {
    const controller = new AbortController();
    actions.current.add(controller);
    return controller;
  }

  function finishAction(controller: AbortController) {
    actions.current.delete(controller);
  }

  async function addToken(e: FormEvent) {
    e.preventDefault();
    if (!isAdmin) return;
    setErr('');
    const cleanName = name.trim();
    const cleanSource = source.trim();
    if (!cleanName || !cleanSource) {
      setErr('名称和 source 不能为空');
      return;
    }
    const controller = startAction();
    setCreating(true);
    try {
      const r = await api<{ id: number; token: string; name?: string; source?: string; enabled?: number }>('/api/tokens', {
        method: 'POST',
        body: JSON.stringify({ name: cleanName, source: cleanSource }),
        signal: controller.signal,
      });
      setCreated(r.token);
      setTokens((current) => [...current, {
        id: r.id,
        token_hint: `${r.token.slice(0, 6)}...${r.token.slice(-4)}`,
        name: r.name ?? cleanName,
        source: r.source ?? cleanSource,
        enabled: r.enabled ?? 1,
        created_at: new Date().toISOString(),
        last_used_at: null,
      }]);
      setName('');
    } catch (error: unknown) {
      if (!isAbortError(error)) setErr(errorMessage(error, 'Token 创建失败'));
    } finally {
      finishAction(controller);
      if (!controller.signal.aborted) setCreating(false);
    }
  }

  async function toggle(t: IngestToken) {
    if (!isAdmin) return;
    const controller = startAction();
    setErr('');
    setTogglingId(t.id);
    try {
      await api(`/api/tokens/${t.id}`, {
        method: 'PATCH',
        body: JSON.stringify({ enabled: !t.enabled }),
        signal: controller.signal,
      });
      setTokens((current) => current.map((item) => (
        item.id === t.id ? { ...item, enabled: item.enabled ? 0 : 1 } : item
      )));
    } catch (error: unknown) {
      if (!isAbortError(error)) setErr(errorMessage(error, 'Token 状态更新失败'));
    } finally {
      finishAction(controller);
      if (!controller.signal.aborted) setTogglingId(null);
    }
  }

  async function changePwd(e: FormEvent) {
    e.preventDefault();
    setMsg('');
    const controller = startAction();
    setChangingPassword(true);
    try {
      const result = await api<{ ok: boolean; token?: string }>('/api/auth/password', {
        method: 'POST',
        body: JSON.stringify({ old_password: op, new_password: np }),
        signal: controller.signal,
      });
      if (result.token) setToken(result.token);
      setMsg('密码已更新');
      setOp(''); setNp('');
    } catch (error: unknown) {
      if (!isAbortError(error)) setMsg(errorMessage(error, '密码更新失败'));
    } finally {
      finishAction(controller);
      if (!controller.signal.aborted) setChangingPassword(false);
    }
  }

  return (
    <div className="space-y-4 max-w-6xl">
      <Panel>
        <PanelTitle title="账号" extra={<span className="text-xs text-slate-500">{user?.username} · {user?.plan} · {user?.role}</span>} />
        <form onSubmit={changePwd} className="flex flex-wrap gap-2">
          <Field required type="password" placeholder="当前密码" value={op} onChange={(e) => setOp(e.target.value)} />
          <Field required minLength={12} type="password" placeholder="新密码（至少 12 位）" value={np} onChange={(e) => setNp(e.target.value)} />
          <Btn disabled={changingPassword}>{changingPassword ? '修改中…' : '修改密码'}</Btn>
        </form>
        {msg && <div className="mt-3 text-xs text-slate-500">{msg}</div>}
      </Panel>

      {/* 受限账号才渲染，组件内部按 user.src.unlimited 自己判空 */}
      <SrcPicker />

      <Panel><AiCallStatistics isAdmin={isAdmin} /></Panel>

      {isAdmin && <UserManagement />}

      {isAdmin && <InvitationManagement />}

      {(isAdmin || user?.ai_access_enabled) && <AiApiTokenManagement />}

      {isAdmin && (
        <Panel>
          <PanelTitle title="接入 Token" />
          <p className="text-xs text-slate-500 mb-3 leading-5">
            Ghost 同步器及其他收集工具通过 <code className="font-mono text-slate-600">Authorization: Bearer</code> 上报资产到 X。
          </p>
          <form onSubmit={addToken} className="flex flex-wrap gap-2 mb-4">
            <Field required placeholder="名称，如 ghost-local" value={name} onChange={(e) => setName(e.target.value)} />
            <Field placeholder="source" value={source} onChange={(e) => setSource(e.target.value)} />
            <Btn disabled={creating} variant="primary">{creating ? '生成中…' : '生成 Token'}</Btn>
          </form>
          {created && (
            <div className="mb-4 p-3 rounded-md bg-emerald-50 text-emerald-800 text-xs font-mono break-all">
              新 Token（只显示一次）：{created}
            </div>
          )}
          <ErrorBanner message={err} />
          {loading && tokens.length === 0 ? (
            <LoadingBlock label="正在加载接入 Token…" />
          ) : tokens.length === 0 ? (
            <EmptyState title="还没有接入 Token" desc="生成 Token 后交给采集节点，即可把资产同步进 X。" />
          ) : (
            <table className="w-full text-sm">
              <thead className="text-xs text-slate-500 text-left">
                <tr>
                  <th className="py-2 font-medium">名称</th>
                  <th className="font-medium">来源</th>
                  <th className="font-medium">状态</th>
                  <th className="font-medium">最近使用</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {tokens.map((t) => (
                  <tr key={t.id} className="border-t border-slate-100">
                    <td className="py-2">{t.name}</td>
                    <td className="font-mono text-xs">{t.source}</td>
                    <td>{t.enabled ? '启用' : '停用'}</td>
                    <td className="text-xs text-slate-400">{fmtTime(t.last_used_at)}</td>
                    <td>
                      <button disabled={togglingId !== null} className="text-xs text-accent disabled:opacity-40" onClick={() => void toggle(t)}>
                        {togglingId === t.id ? '处理中…' : t.enabled ? '停用' : '启用'}
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </Panel>
      )}
    </div>
  );
}
