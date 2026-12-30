import { useEffect, useRef, useState, type FormEvent, type ReactNode } from 'react';
import {
  Download, ExternalLink, FileUp, Pencil, Plus, RefreshCw, Search, Trash2, X,
} from 'lucide-react';
import { api, download, errorMessage, isAbortError, qs } from '../api';
import { useAuth } from '../auth';
import { Pager } from '../components/Pager';
import { Btn, EmptyState, ErrorBanner, Field, LoadingBlock, PageHeader, Panel, Select } from '../components/ui';
import { cls, fmtTime } from '../lib';
import type { HaeManifest, HaeRule, HaeRuleGroup, PageResult } from '../types';

const COLOR_OPTIONS = ['red', 'orange', 'yellow', 'green', 'cyan', 'blue', 'purple', 'gray'];
const COLOR_CLASS: Record<string, string> = {
  red: 'bg-red-500', orange: 'bg-orange-500', yellow: 'bg-yellow-400', green: 'bg-emerald-500',
  cyan: 'bg-cyan-500', blue: 'bg-blue-500', purple: 'bg-violet-500', gray: 'bg-slate-400',
};
const SCOPE_OPTIONS = [
  'any', 'any header', 'request', 'request header', 'request body',
  'response', 'response header', 'response body',
];

type RuleDraft = {
  group_name: string;
  name: string;
  loaded: boolean;
  f_regex: string;
  s_regex: string;
  format: string;
  color: string;
  scope: string;
  engine: string;
  case_sensitive: boolean;
  validator_command: string;
  validator_timeout: string;
  validator_bulk: string;
};

const EMPTY_DRAFT: RuleDraft = {
  group_name: '', name: '', loaded: true, f_regex: '', s_regex: '', format: '{0}',
  color: 'green', scope: 'response body', engine: 'dfa', case_sensitive: false,
  validator_command: '', validator_timeout: '3000', validator_bulk: '1',
};

export function regexSummary(value: string, limit = 96): string {
  const clean = String(value || '').replace(/\s+/g, ' ').trim();
  if (!clean) return '—';
  return clean.length > limit ? `${clean.slice(0, Math.max(1, limit - 1))}…` : clean;
}

function ruleDraft(rule: HaeRule | null): RuleDraft {
  if (!rule) return { ...EMPTY_DRAFT };
  return {
    group_name: rule.group_name,
    name: rule.name,
    loaded: Boolean(rule.loaded),
    f_regex: rule.f_regex || '',
    s_regex: rule.s_regex || '',
    format: rule.format || '{0}',
    color: rule.color || 'green',
    scope: rule.scope || 'response body',
    engine: rule.engine || 'dfa',
    case_sensitive: Boolean(rule.case_sensitive ?? rule.sensitive),
    validator_command: rule.validator || '',
    validator_timeout: String(rule.validator_timeout ?? 3000),
    validator_bulk: String(rule.validator_bulk ?? 1),
  };
}

export default function Rules() {
  const { user } = useAuth();
  const isAdmin = user?.role === 'admin';
  const [data, setData] = useState<PageResult<HaeRule> | null>(null);
  const [groups, setGroups] = useState<HaeRuleGroup[]>([]);
  const [manifest, setManifest] = useState<HaeManifest | null>(null);
  const [queryInput, setQueryInput] = useState('');
  const [query, setQuery] = useState('');
  const [group, setGroup] = useState('');
  const [loaded, setLoaded] = useState('');
  const [setId, setSetId] = useState('');
  const [page, setPage] = useState(1);
  const [size, setSize] = useState(30);
  const [loading, setLoading] = useState(true);
  const [action, setAction] = useState('');
  const [error, setError] = useState('');
  const [message, setMessage] = useState('');
  const [editing, setEditing] = useState<HaeRule | 'new' | null>(null);
  const [importOpen, setImportOpen] = useState(false);
  const requestId = useRef(0);
  const listRequest = useRef<AbortController | null>(null);
  const metaRequest = useRef<AbortController | null>(null);
  const actionRequest = useRef<AbortController | null>(null);

  useEffect(() => {
    const timer = window.setTimeout(() => {
      setQuery(queryInput.trim());
      setPage(1);
    }, 250);
    return () => window.clearTimeout(timer);
  }, [queryInput]);

  async function loadMeta() {
    metaRequest.current?.abort();
    const controller = new AbortController();
    metaRequest.current = controller;
    try {
      const [groupResult, manifestResult] = await Promise.all([
        api<{ groups: HaeRuleGroup[] }>('/api/rules/groups', { signal: controller.signal }),
        api<HaeManifest>('/api/rules/manifest', { signal: controller.signal }),
      ]);
      setGroups(Array.isArray(groupResult.groups) ? groupResult.groups : []);
      setManifest({
        ...manifestResult,
        sets: Array.isArray(manifestResult.sets) ? manifestResult.sets : [],
      });
    } catch (cause: unknown) {
      if (!isAbortError(cause)) setError(errorMessage(cause, '规则元数据加载失败'));
    }
  }

  async function loadRules() {
    listRequest.current?.abort();
    const controller = new AbortController();
    listRequest.current = controller;
    const currentRequest = ++requestId.current;
    setLoading(true);
    setError('');
    try {
      const result = await api<PageResult<HaeRule>>(`/api/rules${qs({
        q: query, group, loaded, set_id: setId, page, size,
      })}`, { signal: controller.signal });
      if (currentRequest === requestId.current) setData(result);
    } catch (cause: unknown) {
      if (currentRequest === requestId.current && !isAbortError(cause)) {
        setError(errorMessage(cause, '规则列表加载失败'));
      }
    } finally {
      if (currentRequest === requestId.current && !controller.signal.aborted) setLoading(false);
    }
  }

  useEffect(() => {
    void loadMeta();
    return () => metaRequest.current?.abort();
  }, []);

  useEffect(() => {
    void loadRules();
    return () => listRequest.current?.abort();
  }, [query, group, loaded, setId, page, size]);

  useEffect(() => () => actionRequest.current?.abort(), []);

  useEffect(() => {
    const pages = Math.max(1, Math.ceil((data?.total || 0) / size));
    if (page > pages) setPage(pages);
  }, [data?.total, page, size]);

  async function runAction(label: string, task: (signal: AbortSignal) => Promise<void>) {
    actionRequest.current?.abort();
    const controller = new AbortController();
    actionRequest.current = controller;
    setAction(label);
    setError('');
    setMessage('');
    try {
      await task(controller.signal);
    } catch (cause: unknown) {
      if (!isAbortError(cause)) setError(errorMessage(cause, '规则操作失败'));
    } finally {
      if (!controller.signal.aborted) setAction('');
    }
  }

  async function toggleRule(rule: HaeRule) {
    if (!isAdmin) return;
    await runAction(`toggle-${rule.id}`, async (signal) => {
      await api(`/api/rules/${rule.id}`, {
        method: 'PATCH', body: JSON.stringify({ loaded: !rule.loaded }), signal,
      });
      setData((current) => current ? {
        ...current,
        items: current.items.map((item) => item.id === rule.id ? { ...item, loaded: !item.loaded, modified: true } : item),
      } : current);
      void loadMeta();
    });
  }

  async function removeRule(rule: HaeRule) {
    if (!isAdmin || !confirm(`删除规则「${rule.name}」？此操作无法撤销。`)) return;
    await runAction(`delete-${rule.id}`, async (signal) => {
      await api(`/api/rules/${rule.id}`, { method: 'DELETE', signal });
      setMessage(`已删除规则「${rule.name}」`);
      await Promise.all([loadRules(), loadMeta()]);
    });
  }

  async function syncBundled() {
    if (!isAdmin) return;
    await runAction('sync', async (signal) => {
      await api('/api/rules/sync', { method: 'POST', body: '{}', signal });
      setMessage('官方规则快照已同步');
      await Promise.all([loadRules(), loadMeta()]);
    });
  }

  async function exportRules(format: 'yaml' | 'json') {
    await runAction(`export-${format}`, async (signal) => {
      await download(
        `/api/rules/export${qs({ format, set_id: setId })}`,
        `hae-rules.${format === 'yaml' ? 'yml' : 'json'}`,
        { signal },
      );
    });
  }

  const items = data?.items || [];
  const bundled = manifest?.bundled;
  const repository = String(bundled?.source_url || bundled?.repository || 'https://github.com/overspace-labs/HaE');

  return <div className="min-w-0 space-y-3">
    <PageHeader
      title="匹配规则"
      desc="HaE 规则库与信息收集工具命中结果"
      actions={<>
        <Btn disabled={Boolean(action)} onClick={() => void exportRules('yaml')}><Download size={14} /> YAML</Btn>
        <Btn disabled={Boolean(action)} onClick={() => void exportRules('json')}><Download size={14} /> JSON</Btn>
        {isAdmin && <Btn disabled={Boolean(action)} onClick={() => setImportOpen(true)}><FileUp size={14} /> 导入</Btn>}
        {isAdmin && <Btn disabled={Boolean(action)} variant="primary" onClick={() => setEditing('new')}><Plus size={14} /> 新增规则</Btn>}
      </>}
    />

    <section className="flex flex-wrap items-center gap-x-5 gap-y-2 rounded-lg border border-slate-200 bg-white px-4 py-3 text-xs text-slate-500" aria-label="规则来源">
      <div className="min-w-0 max-w-full break-all">
        <span className="font-medium text-slate-800">{String(bundled?.name || 'HaE Official Rules')}</span>
        <span className="ml-2 break-all font-mono text-[11px]">{String(bundled?.version || '内置快照')}</span>
      </div>
      <a href={repository} target="_blank" rel="noreferrer" className="inline-flex items-center gap-1 text-blue-700 hover:underline">
        {String(bundled?.source || 'overspace-labs/HaE')} <ExternalLink size={11} />
      </a>
      <a href={String(bundled?.license_url || repository)} target="_blank" rel="noreferrer" className="inline-flex items-center gap-1 text-slate-600 hover:text-blue-700 hover:underline">
        {String(bundled?.license || 'Apache-2.0')} <ExternalLink size={11} />
      </a>
      {manifest?.totals && <div className="flex flex-wrap gap-3 font-mono text-[11px] text-slate-400">
        <span>{manifest.totals.rules} rules</span><span>{manifest.totals.loaded} loaded</span><span>{manifest.totals.modified} modified</span>
      </div>}
      {isAdmin && <button type="button" disabled={Boolean(action)} onClick={() => void syncBundled()} className="ml-auto inline-flex items-center gap-1 text-slate-500 hover:text-blue-700 disabled:opacity-40">
        <RefreshCw size={12} className={action === 'sync' ? 'animate-spin' : ''} /> 同步内置快照
      </button>}
    </section>

    <div className="grid gap-2 sm:grid-cols-2 xl:grid-cols-[minmax(220px,1fr)_190px_150px_220px_auto]">
      <div className="relative min-w-0">
        <Search size={14} className="pointer-events-none absolute left-3 top-2.5 text-slate-400" />
        <Field className="w-full pl-9" value={queryInput} onChange={(event) => setQueryInput(event.target.value)} placeholder="规则名称或 Regex" />
      </div>
      <Select value={group} onChange={(event) => { setGroup(event.target.value); setPage(1); }}>
        <option value="">全部分组</option>
        {groups.map((item) => <option key={item.name} value={item.name}>{item.name} ({item.count})</option>)}
      </Select>
      <Select value={loaded} onChange={(event) => { setLoaded(event.target.value); setPage(1); }}>
        <option value="">全部状态</option><option value="true">已启用</option><option value="false">已停用</option>
      </Select>
      <Select value={setId} onChange={(event) => { setSetId(event.target.value); setPage(1); }}>
        <option value="">全部来源</option>
        {(manifest?.sets || []).map((set) => <option key={set.id} value={set.id}>{set.name} · {set.source}</option>)}
      </Select>
      {loading && <span className="self-center whitespace-nowrap text-xs text-slate-400">查询中…</span>}
    </div>

    <ErrorBanner message={error} />
    {message && <div className="rounded-md border border-emerald-200 bg-emerald-50 px-4 py-2.5 text-sm text-emerald-700">{message}</div>}

    <Panel padded={false}>
      {loading && !data ? <LoadingBlock label="正在加载规则…" /> : items.length === 0 ? (
        <EmptyState title="没有匹配规则" desc="当前筛选条件下没有规则记录。" />
      ) : <>
        <div className="divide-y divide-slate-100 md:hidden">
          {items.map((rule) => <article key={rule.id} className="min-w-0 px-4 py-3">
            <div className="flex min-w-0 items-start justify-between gap-3">
              <div className="min-w-0">
                <div className="font-medium text-slate-800">{rule.name}</div>
                <div className="mt-1 flex flex-wrap items-center gap-1.5 text-[11px] text-slate-400"><span>{rule.group_name}</span>{rule.modified && <span className="rounded bg-amber-50 px-1 py-0.5 text-amber-700">已修改</span>}<span className="font-mono text-[10px]">{rule.set_name || rule.set_source}</span></div>
              </div>
              {isAdmin ? <Toggle checked={Boolean(rule.loaded)} disabled={Boolean(action)} label={`${rule.loaded ? '停用' : '启用'} ${rule.name}`} onChange={() => void toggleRule(rule)} /> : <span className={rule.loaded ? 'text-emerald-700' : 'text-slate-400'}>{rule.loaded ? '启用' : '停用'}</span>}
            </div>
            <div className="mt-3 space-y-1 font-mono text-[11px] leading-5 text-slate-600">
              <div className="flex min-w-0 gap-2" title={rule.f_regex}><span className="shrink-0 text-blue-600">F</span><span className="min-w-0 break-all">{regexSummary(rule.f_regex, 140)}</span></div>
              <div className="flex min-w-0 gap-2 text-slate-400" title={rule.s_regex}><span className="shrink-0 text-violet-600">S</span><span className="min-w-0 break-all">{regexSummary(rule.s_regex, 140)}</span></div>
            </div>
            <div className="mt-3 grid grid-cols-3 gap-3 text-[11px] text-slate-500">
              <div className="min-w-0"><div className="text-[10px] text-slate-400">Scope</div><div className="mt-1 break-words">{rule.scope || '—'}</div></div>
              <div><div className="text-[10px] text-slate-400">Engine</div><span className="mt-1 inline-block rounded border border-slate-200 bg-slate-50 px-1.5 py-0.5 font-mono">{rule.engine || '—'}</span></div>
              <div><div className="text-[10px] text-slate-400">颜色</div><span className="mt-1 inline-flex items-center gap-1.5"><span className={cls('h-3 w-3 rounded-sm border border-black/10', COLOR_CLASS[rule.color] || 'bg-slate-300')} />{rule.color}</span></div>
            </div>
            <div className="mt-3 flex flex-wrap items-center gap-2 border-t border-slate-100 pt-2 text-[11px] text-slate-400">
              <span className={(rule.case_sensitive ?? rule.sensitive) ? 'text-blue-700' : 'text-slate-400'}>{(rule.case_sensitive ?? rule.sensitive) ? '区分大小写' : '忽略大小写'}</span>
              <span>{fmtTime(rule.updated_at)}</span>
              {isAdmin && <div className="ml-auto flex items-center"><button type="button" title="编辑规则" disabled={Boolean(action)} onClick={() => setEditing(rule)} className="p-1.5 text-slate-400 hover:text-blue-700 disabled:opacity-40"><Pencil size={14} /></button><button type="button" title="删除规则" disabled={Boolean(action)} onClick={() => void removeRule(rule)} className="p-1.5 text-slate-400 hover:text-rose-700 disabled:opacity-40"><Trash2 size={14} /></button></div>}
            </div>
          </article>)}
        </div>
        <div className="hidden overflow-x-auto md:block">
        <table className="w-full min-w-[1120px] text-xs">
          <thead className="bg-slate-50 text-left text-slate-500"><tr>
            <th className="w-[18%] px-4 py-2.5 font-medium">规则</th>
            <th className="w-[31%] font-medium">F / S Regex</th>
            <th className="font-medium">Scope</th>
            <th className="font-medium">Engine</th>
            <th className="font-medium">颜色</th>
            <th className="font-medium">大小写</th>
            <th className="font-medium">启用</th>
            <th className="font-medium">更新</th>
            {isAdmin && <th className="px-4 text-right font-medium">操作</th>}
          </tr></thead>
          <tbody>{items.map((rule) => <tr key={rule.id} className="border-t border-slate-100 align-top hover:bg-slate-50/60">
            <td className="px-4 py-2.5">
              <div className="font-medium text-slate-800">{rule.name}</div>
              <div className="mt-1 flex min-w-0 items-center gap-1.5 text-[11px] text-slate-400">
                <span className="max-w-[130px] truncate" title={rule.group_name}>{rule.group_name}</span>
                {rule.modified && <span className="rounded bg-amber-50 px-1 py-0.5 text-amber-700">已修改</span>}
              </div>
              <div className="mt-1 max-w-[220px] truncate font-mono text-[10px] text-slate-400" title={rule.set_name}>{rule.set_name || rule.set_source}</div>
            </td>
            <td className="py-2.5 pr-4 font-mono text-[11px] leading-5 text-slate-600">
              <div className="flex min-w-0 gap-2" title={rule.f_regex}><span className="shrink-0 text-blue-600">F</span><span className="min-w-0 break-all">{regexSummary(rule.f_regex)}</span></div>
              <div className="flex min-w-0 gap-2 text-slate-400" title={rule.s_regex}><span className="shrink-0 text-violet-600">S</span><span className="min-w-0 break-all">{regexSummary(rule.s_regex)}</span></div>
            </td>
            <td className="max-w-[140px] py-2.5 pr-3 text-slate-600">{rule.scope || '—'}</td>
            <td className="py-2.5 pr-3"><span className="rounded border border-slate-200 bg-slate-50 px-1.5 py-0.5 font-mono text-[11px] text-slate-600">{rule.engine || '—'}</span></td>
            <td className="py-2.5 pr-3"><span className="inline-flex items-center gap-1.5 text-slate-500"><span className={cls('h-3 w-3 rounded-sm border border-black/10', COLOR_CLASS[rule.color] || 'bg-slate-300')} />{rule.color}</span></td>
            <td className="py-2.5 pr-3">{(rule.case_sensitive ?? rule.sensitive) ? <span className="text-blue-700">区分</span> : <span className="text-slate-400">忽略</span>}</td>
            <td className="py-2.5 pr-3">
              {isAdmin ? <Toggle checked={Boolean(rule.loaded)} disabled={Boolean(action)} label={`${rule.loaded ? '停用' : '启用'} ${rule.name}`} onChange={() => void toggleRule(rule)} /> : <span className={rule.loaded ? 'text-emerald-700' : 'text-slate-400'}>{rule.loaded ? '启用' : '停用'}</span>}
            </td>
            <td className="whitespace-nowrap py-2.5 pr-3 text-[11px] text-slate-400">{fmtTime(rule.updated_at)}</td>
            {isAdmin && <td className="whitespace-nowrap px-4 py-2 text-right">
              <button type="button" title="编辑规则" disabled={Boolean(action)} onClick={() => setEditing(rule)} className="p-1.5 text-slate-400 hover:text-blue-700 disabled:opacity-40"><Pencil size={14} /></button>
              <button type="button" title="删除规则" disabled={Boolean(action)} onClick={() => void removeRule(rule)} className="p-1.5 text-slate-400 hover:text-rose-700 disabled:opacity-40"><Trash2 size={14} /></button>
            </td>}
          </tr>)}</tbody>
        </table>
        </div>
      </>}
    </Panel>
    <Pager disabled={loading || Boolean(action)} page={page} size={size} total={data?.total || 0} onPage={setPage} onSize={(value) => { setSize(value); setPage(1); }} />

    {editing && <RuleEditor
      rule={editing === 'new' ? null : editing}
      groups={groups.map((item) => item.name)}
      busy={action === 'save'}
      onClose={() => setEditing(null)}
      onSave={async (draft) => {
        await runAction('save', async (signal) => {
          const validator = draft.validator_command.trim() ? {
            command: draft.validator_command.trim(),
            timeout: Number(draft.validator_timeout) || 3000,
            bulk: Number(draft.validator_bulk) || 1,
          } : null;
          const payload = {
            group_name: draft.group_name.trim(), name: draft.name.trim(), loaded: draft.loaded,
            f_regex: draft.f_regex, s_regex: draft.s_regex, format: draft.format || '{0}',
            color: draft.color, scope: draft.scope, engine: draft.engine,
            sensitive: draft.case_sensitive, validator,
          };
          await api(editing === 'new' ? '/api/rules' : `/api/rules/${editing.id}`, {
            method: editing === 'new' ? 'POST' : 'PATCH', body: JSON.stringify(payload), signal,
          });
          setEditing(null);
          setMessage(editing === 'new' ? '规则已创建' : '规则已保存');
          await Promise.all([loadRules(), loadMeta()]);
        });
      }}
    />}
    {importOpen && <ImportRules
      busy={action === 'import'}
      onClose={() => setImportOpen(false)}
      onImport={async (payload) => {
        await runAction('import', async (signal) => {
          const result = await api<{ inserted: number; updated: number; unchanged?: number; skipped_modified?: number; total: number }>('/api/rules/import', {
            method: 'POST', body: JSON.stringify(payload), signal,
          });
          setImportOpen(false);
          setMessage(`导入完成：新增 ${result.inserted}，更新 ${result.updated}，保持 ${result.unchanged ?? 0}，共 ${result.total}`);
          await Promise.all([loadRules(), loadMeta()]);
        });
      }}
    />}
  </div>;
}

function Toggle({ checked, disabled, label, onChange }: { checked: boolean; disabled?: boolean; label: string; onChange: () => void }) {
  return <button type="button" role="switch" aria-checked={checked} aria-label={label} title={label} disabled={disabled} onClick={onChange} className={cls(
    'relative h-5 w-9 rounded-full transition-colors disabled:opacity-40', checked ? 'bg-blue-600' : 'bg-slate-300',
  )}><span className={cls('absolute top-0.5 h-4 w-4 rounded-full bg-white shadow-sm transition-transform', checked ? 'left-[18px]' : 'left-0.5')} /></button>;
}

function Modal({ title, onClose, children, wide = false }: { title: string; onClose: () => void; children: ReactNode; wide?: boolean }) {
  useEffect(() => {
    const previous = document.body.style.overflow;
    document.body.style.overflow = 'hidden';
    const close = (event: KeyboardEvent) => { if (event.key === 'Escape') onClose(); };
    window.addEventListener('keydown', close);
    return () => { document.body.style.overflow = previous; window.removeEventListener('keydown', close); };
  }, [onClose]);
  return <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/40 p-3 sm:p-6" onMouseDown={onClose}>
    <section role="dialog" aria-modal="true" aria-label={title} className={cls('flex max-h-[94vh] w-full flex-col overflow-hidden rounded-lg border border-slate-200 bg-white shadow-xl', wide ? 'max-w-4xl' : 'max-w-2xl')} onMouseDown={(event) => event.stopPropagation()}>
      <header className="flex h-12 shrink-0 items-center justify-between border-b border-slate-200 px-4"><h3 className="text-sm font-semibold text-slate-900">{title}</h3><button type="button" title="关闭" aria-label="关闭" onClick={onClose} className="p-1 text-slate-400 hover:text-slate-700"><X size={17} /></button></header>
      {children}
    </section>
  </div>;
}

function RuleEditor({ rule, groups, busy, onClose, onSave }: { rule: HaeRule | null; groups: string[]; busy: boolean; onClose: () => void; onSave: (draft: RuleDraft) => Promise<void> }) {
  const [draft, setDraft] = useState(() => ruleDraft(rule));
  const [localError, setLocalError] = useState('');
  const set = <K extends keyof RuleDraft>(key: K, value: RuleDraft[K]) => setDraft((current) => ({ ...current, [key]: value }));
  async function submit(event: FormEvent) {
    event.preventDefault();
    if (!draft.group_name.trim() || !draft.name.trim() || !draft.f_regex.trim()) {
      setLocalError('分组、名称和 F Regex 不能为空');
      return;
    }
    setLocalError('');
    await onSave(draft);
  }
  return <Modal title={rule ? `编辑规则 · ${rule.name}` : '新增规则'} onClose={onClose} wide>
    <form onSubmit={submit} className="min-h-0 overflow-y-auto">
      <div className="grid gap-4 p-4 sm:grid-cols-2">
        <label className="text-xs text-slate-600">分组<Field required list="hae-rule-groups" className="mt-1 w-full" value={draft.group_name} onChange={(event) => set('group_name', event.target.value)} /></label>
        <datalist id="hae-rule-groups">{groups.map((group) => <option key={group} value={group} />)}</datalist>
        <label className="text-xs text-slate-600">规则名称<Field required className="mt-1 w-full" value={draft.name} onChange={(event) => set('name', event.target.value)} /></label>
        <label className="text-xs text-slate-600 sm:col-span-2">F Regex<textarea required rows={4} className="mt-1 w-full resize-y rounded-md border border-slate-200 bg-white px-3 py-2 font-mono text-xs leading-5 text-slate-800 outline-none focus:border-blue-500" value={draft.f_regex} onChange={(event) => set('f_regex', event.target.value)} /></label>
        <label className="text-xs text-slate-600 sm:col-span-2">S Regex<textarea rows={2} className="mt-1 w-full resize-y rounded-md border border-slate-200 bg-white px-3 py-2 font-mono text-xs leading-5 text-slate-800 outline-none focus:border-blue-500" value={draft.s_regex} onChange={(event) => set('s_regex', event.target.value)} /></label>
        <label className="text-xs text-slate-600">Format<Field className="mt-1 w-full font-mono" value={draft.format} onChange={(event) => set('format', event.target.value)} /></label>
        <label className="text-xs text-slate-600">Scope<Select className="mt-1 w-full" value={draft.scope} onChange={(event) => set('scope', event.target.value)}>{[...new Set([...SCOPE_OPTIONS, draft.scope])].map((scope) => <option key={scope} value={scope}>{scope}</option>)}</Select></label>
        <fieldset className="text-xs text-slate-600"><legend className="mb-1">Engine</legend><div className="inline-flex rounded-md border border-slate-200 p-0.5">{['dfa', 'nfa'].map((engine) => <button key={engine} type="button" onClick={() => set('engine', engine)} className={cls('h-7 min-w-14 rounded px-3 font-mono text-xs', draft.engine === engine ? 'bg-blue-50 text-blue-700' : 'text-slate-500 hover:bg-slate-50')}>{engine}</button>)}</div></fieldset>
        <fieldset className="text-xs text-slate-600"><legend className="mb-1">颜色</legend><div className="flex flex-wrap gap-1.5">{COLOR_OPTIONS.map((color) => <button key={color} type="button" title={color} aria-label={color} aria-pressed={draft.color === color} onClick={() => set('color', color)} className={cls('flex h-7 w-7 items-center justify-center rounded border', draft.color === color ? 'border-slate-800 bg-slate-100' : 'border-slate-200 hover:border-slate-400')}><span className={cls('h-3.5 w-3.5 rounded-sm', COLOR_CLASS[color])} /></button>)}</div></fieldset>
        <label className="flex items-center gap-2 text-xs text-slate-600"><input type="checkbox" checked={draft.loaded} onChange={(event) => set('loaded', event.target.checked)} /> 启用规则</label>
        <label className="flex items-center gap-2 text-xs text-slate-600"><input type="checkbox" checked={draft.case_sensitive} onChange={(event) => set('case_sensitive', event.target.checked)} /> 区分大小写</label>
        <details className="sm:col-span-2"><summary className="cursor-pointer text-xs font-medium text-slate-600">Validator</summary><div className="mt-3 grid gap-3 sm:grid-cols-[minmax(0,1fr)_140px_120px]"><label className="text-xs text-slate-600">Command<Field className="mt-1 w-full font-mono" value={draft.validator_command} onChange={(event) => set('validator_command', event.target.value)} /></label><label className="text-xs text-slate-600">Timeout (ms)<Field type="number" min={1} max={60000} className="mt-1 w-full" value={draft.validator_timeout} onChange={(event) => set('validator_timeout', event.target.value)} /></label><label className="text-xs text-slate-600">Bulk<Field type="number" min={1} max={10000} className="mt-1 w-full" value={draft.validator_bulk} onChange={(event) => set('validator_bulk', event.target.value)} /></label></div></details>
      </div>
      {localError && <div className="px-4 pb-3"><ErrorBanner message={localError} /></div>}
      <footer className="flex justify-end gap-2 border-t border-slate-200 px-4 py-3"><Btn type="button" disabled={busy} onClick={onClose}>取消</Btn><Btn type="submit" disabled={busy} variant="primary">{busy ? '保存中…' : '保存规则'}</Btn></footer>
    </form>
  </Modal>;
}

type ImportPayload = {
  content: string;
  format: 'yaml' | 'json';
  name?: string;
  source?: string;
  version?: string;
  source_url?: string;
  license?: string;
  replace?: boolean;
};

function ImportRules({ busy, onClose, onImport }: { busy: boolean; onClose: () => void; onImport: (payload: ImportPayload) => Promise<void> }) {
  const [content, setContent] = useState('');
  const [format, setFormat] = useState<'yaml' | 'json'>('yaml');
  const [name, setName] = useState('');
  const [source, setSource] = useState('manual');
  const [version, setVersion] = useState('');
  const [sourceUrl, setSourceUrl] = useState('');
  const [license, setLicense] = useState('');
  const [replace, setReplace] = useState(false);
  const [localError, setLocalError] = useState('');
  async function readFile(file: File | undefined) {
    if (!file) return;
    setContent(await file.text());
    setFormat(file.name.toLowerCase().endsWith('.json') ? 'json' : 'yaml');
    if (!name) setName(file.name.replace(/\.(ya?ml|json)$/i, ''));
  }
  async function submit(event: FormEvent) {
    event.preventDefault();
    if (!content.trim()) { setLocalError('请选择规则文件或粘贴规则内容'); return; }
    setLocalError('');
    await onImport({
      content, format, name: name.trim() || undefined, source: source.trim() || undefined,
      version: version.trim() || undefined, source_url: sourceUrl.trim() || undefined,
      license: license.trim() || undefined, replace,
    });
  }
  return <Modal title="导入 HaE 规则" onClose={onClose} wide>
    <form onSubmit={submit} className="min-h-0 overflow-y-auto">
      <div className="grid gap-3 p-4 sm:grid-cols-2">
        <label className="text-xs text-slate-600 sm:col-span-2">规则文件<input type="file" accept=".yml,.yaml,.json,text/yaml,application/json" onChange={(event) => void readFile(event.target.files?.[0])} className="mt-1 block w-full rounded-md border border-slate-200 bg-slate-50 px-3 py-2 text-xs text-slate-600 file:mr-3 file:border-0 file:bg-transparent file:text-xs file:text-blue-700" /></label>
        <label className="text-xs text-slate-600">规则集名称<Field className="mt-1 w-full" value={name} onChange={(event) => setName(event.target.value)} placeholder="例如 Team Rules" /></label>
        <label className="text-xs text-slate-600">格式<Select className="mt-1 w-full" value={format} onChange={(event) => setFormat(event.target.value as 'yaml' | 'json')}><option value="yaml">YAML</option><option value="json">JSON</option></Select></label>
        <label className="text-xs text-slate-600">来源<Field className="mt-1 w-full" value={source} onChange={(event) => setSource(event.target.value)} /></label>
        <label className="text-xs text-slate-600">版本<Field className="mt-1 w-full" value={version} onChange={(event) => setVersion(event.target.value)} /></label>
        <label className="text-xs text-slate-600">来源 URL<Field type="url" className="mt-1 w-full" value={sourceUrl} onChange={(event) => setSourceUrl(event.target.value)} /></label>
        <label className="text-xs text-slate-600">许可证<Field className="mt-1 w-full" value={license} onChange={(event) => setLicense(event.target.value)} placeholder="Apache-2.0" /></label>
        <label className="flex items-center gap-2 text-xs text-slate-600 sm:col-span-2"><input type="checkbox" checked={replace} onChange={(event) => setReplace(event.target.checked)} /> 替换同一规则集中未修改的旧规则</label>
        <label className="text-xs text-slate-600 sm:col-span-2">YAML / JSON<textarea rows={12} className="mt-1 w-full resize-y rounded-md border border-slate-200 bg-white px-3 py-2 font-mono text-[11px] leading-5 text-slate-800 outline-none focus:border-blue-500" value={content} onChange={(event) => setContent(event.target.value)} /></label>
      </div>
      {localError && <div className="px-4 pb-3"><ErrorBanner message={localError} /></div>}
      <footer className="flex justify-end gap-2 border-t border-slate-200 px-4 py-3"><Btn type="button" disabled={busy} onClick={onClose}>取消</Btn><Btn type="submit" disabled={busy} variant="primary"><FileUp size={14} /> {busy ? '导入中…' : '导入规则'}</Btn></footer>
    </form>
  </Modal>;
}
