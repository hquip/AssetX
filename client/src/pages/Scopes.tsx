import { useEffect, useRef, useState, type FormEvent } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { Copy, Globe2, Plus, Search, X } from 'lucide-react';
import { api, errorMessage, isAbortError, qs } from '../api';
import { useAuth } from '../auth';
import type { PageResult, Scope, Vendor } from '../types';
import { fmtTime } from '../lib';
import { getScopePage, getVendors, invalidateScopes, invalidateVendors } from '../referenceData';
import { Pager } from '../components/Pager';
import { Btn, EmptyState, ErrorBanner, Field, LoadingBlock, PageHeader, Panel, Select } from '../components/ui';

export default function Scopes() {
  const { user } = useAuth();
  const [params, setParams] = useSearchParams();
  const rawVendor = params.get('vendor_id') || '';
  const vendorFilter = /^\d+$/.test(rawVendor) && Number.isSafeInteger(Number(rawVendor)) && Number(rawVendor) > 0 ? Number(rawVendor) : undefined;
  const canManage = user?.role === 'admin' || user?.role === 'operator';
  const [items, setItems] = useState<Scope[]>([]);
  const [vendors, setVendors] = useState<Vendor[]>([]);
  const [domain, setDomain] = useState('');
  const [vendor_id, setVendorId] = useState(vendorFilter ? String(vendorFilter) : '');
  const [editing, setEditing] = useState<Scope | null>(null);
  const [err, setErr] = useState('');
  const [busy, setBusy] = useState(false);
  const [saving, setSaving] = useState(false);
  const [formOpen, setFormOpen] = useState(false);
  const [copied, setCopied] = useState(false);
  const [page, setPage] = useState(1);
  const [size, setSize] = useState(30);
  const [total, setTotal] = useState(0);
  const [search, setSearch] = useState('');   // 输入框里的字
  const [q, setQ] = useState('');             // 防抖后真正发出去的关键词
  const pagination = useRef({ page, size, q, vendorFilter });
  const loadRequest = useRef<AbortController | null>(null);
  const actionRequest = useRef<AbortController | null>(null);
  pagination.current = { page, size, q, vendorFilter };

  async function load() {
    loadRequest.current?.abort();
    const controller = new AbortController();
    loadRequest.current = controller;
    setBusy(true);
    setErr('');
    try {
      const current = pagination.current;
      const result = current.vendorFilter
        ? await api<PageResult<Scope>>(`/api/scopes${qs({ page: current.page, size: current.size, q: current.q, vendor_id: current.vendorFilter })}`, { signal: controller.signal })
        : await getScopePage(current.page, current.size, current.q, controller.signal);
      setItems(result.items);
      setTotal(result.total);
    } catch (error: unknown) {
      if (!isAbortError(error)) setErr(errorMessage(error, '根域列表加载失败'));
    } finally {
      if (!controller.signal.aborted) setBusy(false);
    }
  }
  useEffect(() => {
    void load();
    return () => loadRequest.current?.abort();
  }, [page, size, q, vendorFilter]);
  useEffect(() => { setPage(1); setCopied(false); }, [vendorFilter]);
  useEffect(() => { setCopied(false); }, [page, size, q]);

  // 8000 多个根域靠翻页找不现实。等手停 300ms 再查，换关键词回到第一页。
  useEffect(() => {
    const timer = setTimeout(() => {
      setQ(search.trim().toLowerCase());
      setPage(1);
    }, 300);
    return () => clearTimeout(timer);
  }, [search]);

  useEffect(() => {
    if (!canManage) return;
    const controller = new AbortController();
    getVendors(controller.signal)
      .then(setVendors)
      .catch((error: unknown) => {
        if (!isAbortError(error)) setErr(errorMessage(error, '厂商选项加载失败'));
      });
    return () => {
      controller.abort();
    };
  }, [canManage]);

  useEffect(() => () => actionRequest.current?.abort(), []);

  function resetForm() {
    setEditing(null);
    setDomain('');
    setVendorId(vendorFilter ? String(vendorFilter) : '');
    setFormOpen(false);
  }

  function startEdit(s: Scope) {
    setFormOpen(true);
    setEditing(s);
    setDomain(s.domain);
    setVendorId(s.vendor_id ? String(s.vendor_id) : '');
    setErr('');
  }

  async function onSubmit(e: FormEvent) {
    e.preventDefault();
    if (!canManage) return;
    setErr('');
    const cleanDomain = domain.trim().toLowerCase();
    if (!cleanDomain) {
      setErr('请输入根域名');
      return;
    }
    const payload = { domain: cleanDomain, vendor_id: vendor_id ? Number(vendor_id) : null };
    actionRequest.current?.abort();
    const controller = new AbortController();
    actionRequest.current = controller;
    setSaving(true);
    try {
      if (editing) {
        await api(`/api/scopes/${editing.id}`, {
          method: 'PATCH',
          body: JSON.stringify(payload),
          signal: controller.signal,
        });
      } else {
        await api('/api/scopes', {
          method: 'POST',
          body: JSON.stringify(payload),
          signal: controller.signal,
        });
      }
      invalidateScopes();
      invalidateVendors();
      resetForm();
      await load();
    } catch (error: unknown) {
      if (!isAbortError(error)) setErr(errorMessage(error, '根域保存失败'));
    } finally {
      if (!controller.signal.aborted) setSaving(false);
    }
  }

  async function remove(s: Scope) {
    if (!canManage) return;
    if (!confirm(`删除根域「${s.domain}」？关联资产会解除绑定，不会删资产。`)) return;
    setErr('');
    actionRequest.current?.abort();
    const controller = new AbortController();
    actionRequest.current = controller;
    setSaving(true);
    try {
      await api(`/api/scopes/${s.id}`, { method: 'DELETE', signal: controller.signal });
      invalidateScopes();
      invalidateVendors();
      if (editing?.id === s.id) resetForm();
      await load();
    } catch (error: unknown) {
      if (!isAbortError(error)) setErr(errorMessage(error, '根域删除失败'));
    } finally {
      if (!controller.signal.aborted) setSaving(false);
    }
  }

  useEffect(() => {
    const pages = Math.max(1, Math.ceil(total / size) || 1);
    if (page > pages) setPage(pages);
  }, [total, size, page]);

  return (
    <div className="space-y-5">
      <PageHeader eyebrow="测绘范围 / Root Domains" title="根域名" desc="按厂商查看测绘范围，搜索域名或进入对应资产。" actions={<div className="flex flex-wrap gap-2"><Btn disabled={!items.length || busy} onClick={async () => { try { await navigator.clipboard.writeText(items.map((item) => item.domain).join('\n')); setCopied(true); } catch { setErr('复制失败，请允许浏览器访问剪贴板'); } }}><Copy size={13} />{copied ? '本页已复制' : '复制本页根域'}</Btn>{canManage && <Btn variant="primary" onClick={() => { resetForm(); setFormOpen(true); }}><Plus size={14} />新增根域</Btn>}</div>} />
      {vendorFilter && <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-blue-100 bg-blue-50/60 px-4 py-3 text-xs text-slate-600"><span className="flex items-center gap-2"><Globe2 size={14} />当前范围：{vendors.find((item) => item.id === vendorFilter)?.name || items.find((item) => item.vendor_id === vendorFilter)?.vendor_name || `厂商 #${vendorFilter}`}</span><button type="button" className="flex items-center gap-1 text-accent" onClick={() => { const next = new URLSearchParams(params); next.delete('vendor_id'); setParams(next); }}><X size={12} />查看全部根域</button></div>}
      {canManage && formOpen && (
        <form onSubmit={onSubmit} className="rounded-lg bg-white border border-slate-200 p-3 flex flex-wrap gap-2">
          <Field required className="font-mono" placeholder="example.com" value={domain} onChange={(e) => setDomain(e.target.value)} />
          <Select value={vendor_id} onChange={(e) => setVendorId(e.target.value)}>
            <option value="">未关联厂商</option>
            {vendors.map((v) => <option key={v.id} value={v.id}>{v.name}</option>)}
          </Select>
          <Btn disabled={saving} variant="primary">{saving ? '处理中…' : editing ? '保存修改' : '新增根域'}</Btn>
          <Btn disabled={saving} type="button" onClick={resetForm}>取消</Btn>
        </form>
      )}
      <ErrorBanner message={err} />
      <Panel padded={false}>
        {/* 搜索属于列表，放在列表卡片内部，不要和上面的「新增根域」表单混在一起 */}
        <div className="p-3 border-b border-slate-100 flex flex-wrap items-center gap-2">
          <div className="relative flex-1 min-w-[220px]">
            <Search size={14} className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 text-slate-400" />
            <Field
              className="w-full pl-8 font-mono"
              placeholder="搜索根域名"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
            />
          </div>
          <span className="text-xs text-slate-500 tabular-nums">{q ? `匹配 ${total} 个` : `共 ${total} 个`}</span>
          {search && <Btn type="button" disabled={saving} onClick={() => setSearch('')}>清除</Btn>}
        </div>
        {busy && items.length === 0 ? (
          <LoadingBlock label="正在加载根域…" />
        ) : items.length === 0 ? (
          q ? (
            <EmptyState title={`没有匹配「${q}」的根域`} desc="换个关键词试试，或清除搜索查看全部。" />
          ) : (
            <EmptyState title="还没有测绘范围" desc="添加根域名后，入库资产会按域名自动归入对应范围。" />
          )
        ) : (
          <div className="overflow-auto">
            <table className="w-full text-sm">
              <thead className="text-xs text-slate-500 bg-slate-50 text-left">
                <tr>
                  <th className="px-4 py-2.5 font-medium">根域名</th>
                  <th className="font-medium">厂商</th>
                  {/* 同 Vendors：这里数的是资产条数，资产库按子域聚合，两个数对不上是正常的。 */}
                  <th
                    className="font-medium"
                    title="资产记录的条数。资产库按子域聚合展示，点进去看到的行数会比这个小。"
                  >
                    资产条数
                  </th>
                  <th className="font-medium">创建</th>
                  {canManage && <th className="px-4 font-medium">操作</th>}
                </tr>
              </thead>
              <tbody>
                {items.map((s) => (
                  <tr key={s.id} className="border-t border-slate-100">
                    <td className="px-4 py-2 font-mono text-xs">{s.domain}</td>
                    <td className="text-slate-500">{s.vendor_name || '—'}</td>
                    <td>
                      <Link
                        className="text-accent"
                        to={`/assets?scope_id=${s.id}`}
                        title={s.assets != null ? `${s.assets} 条资产，在资产库按子域聚合后行数会更少` : undefined}
                      >
                        {s.assets ?? '—'}
                      </Link>
                    </td>
                    <td className="text-xs text-slate-400">{fmtTime(s.created_at)}</td>
                    {canManage && (
                      <td className="px-4 whitespace-nowrap">
                        <button disabled={saving} className="text-xs text-accent mr-3 disabled:opacity-40" onClick={() => startEdit(s)}>编辑</button>
                        <button disabled={saving} className="text-xs text-rose-600 disabled:opacity-40" onClick={() => void remove(s)}>删除</button>
                      </td>
                    )}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Panel>
      <Pager disabled={busy || saving} page={page} size={size} total={total} onPage={setPage} onSize={(s) => { setSize(s); setPage(1); }} />
    </div>
  );
}
