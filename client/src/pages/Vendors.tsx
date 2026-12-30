import { useEffect, useRef, useState, type FormEvent } from 'react';
import { Link } from 'react-router-dom';
import { Building2, LayoutGrid, List, Plus, RefreshCw, Search } from 'lucide-react';
import { api, errorMessage, isAbortError, qs } from '../api';
import { useAuth } from '../auth';
import type { Vendor } from '../types';
import { fmtTime } from '../lib';
import { invalidateScopes, invalidateVendors } from '../referenceData';
import { Pager } from '../components/Pager';
import { Btn, EmptyState, ErrorBanner, Field, LoadingBlock, PageHeader, Panel, Select } from '../components/ui';
import VendorCard from '../components/VendorCard';
import { SRC_PLATFORMS, platformLabel } from '../platforms';

export default function Vendors() {
  const { user } = useAuth();
  const canManage = user?.role === 'admin' || user?.role === 'operator';
  const [items, setItems] = useState<Vendor[]>([]);
  const [name, setName] = useState('');
  const [note, setNote] = useState('');
  const [editing, setEditing] = useState<Vendor | null>(null);
  const [err, setErr] = useState('');
  const [busy, setBusy] = useState(false);
  const [saving, setSaving] = useState(false);
  const [page, setPage] = useState(1);
  const [size, setSize] = useState(18);
  const [view, setView] = useState<'cards' | 'table'>('cards');
  const [formOpen, setFormOpen] = useState(false);
  const [region, setRegion] = useState<'all' | 'domestic' | 'foreign'>('all');
  const [platform, setPlatform] = useState('');
  const [formRegion, setFormRegion] = useState<'domestic' | 'foreign'>('domestic');
  const [formPlatform, setFormPlatform] = useState('');
  const [total, setTotal] = useState(0);
  const [search, setSearch] = useState('');   // 输入框里的字
  const [q, setQ] = useState('');             // 防抖后真正发出去的关键词
  const pagination = useRef({ page, size, q });
  const loadRequest = useRef<AbortController | null>(null);
  const actionRequest = useRef<AbortController | null>(null);
  pagination.current = { page, size, q };

  async function load() {
    loadRequest.current?.abort();
    const controller = new AbortController();
    loadRequest.current = controller;
    setBusy(true);
    setErr('');
    try {
      const current = pagination.current;
      const result = await api<{ items: Vendor[]; total: number }>(
        `/api/vendors${qs({ page: current.page, size: current.size, q: current.q, region: region === 'all' ? undefined : region, platform: platform || undefined })}`,
        { signal: controller.signal },
      );
      setItems(result.items);
      setTotal(result.total);
    } catch (error: unknown) {
      if (!isAbortError(error)) setErr(errorMessage(error, '厂商列表加载失败'));
    } finally {
      if (!controller.signal.aborted) setBusy(false);
    }
  }
  useEffect(() => {
    void load();
    return () => loadRequest.current?.abort();
  }, [page, size, q, region, platform]);

  // 边打字边发请求没必要，等手停 300ms 再查；换关键词要回到第一页，
  // 否则在第 5 页搜一个只有 3 条结果的词会看到空列表。
  useEffect(() => {
    const timer = setTimeout(() => {
      setQ(search.trim());
      setPage(1);
    }, 300);
    return () => clearTimeout(timer);
  }, [search]);

  useEffect(() => () => actionRequest.current?.abort(), []);

  function resetForm() {
    setEditing(null);
    setName('');
    setNote('');
    setFormRegion('domestic');
    setFormPlatform('');
    setFormOpen(false);
  }

  function startEdit(v: Vendor) {
    setFormOpen(true);
    setEditing(v);
    setName(v.name);
    setNote(v.note || '');
    setFormRegion(v.region === 'foreign' ? 'foreign' : 'domestic');
    setFormPlatform(v.platform || '');
    setErr('');
  }

  async function onSubmit(e: FormEvent) {
    e.preventDefault();
    if (!canManage) return;
    setErr('');
    const cleanName = name.trim();
    if (!cleanName) {
      setErr('请输入厂商名称');
      return;
    }
    actionRequest.current?.abort();
    const controller = new AbortController();
    actionRequest.current = controller;
    setSaving(true);
    try {
      if (editing) {
        await api(`/api/vendors/${editing.id}`, {
          method: 'PATCH',
          body: JSON.stringify({ name: cleanName, note: note.trim(), region: formRegion, platform: formRegion === 'foreign' ? formPlatform.trim() : '' }),
          signal: controller.signal,
        });
      } else {
        await api('/api/vendors', {
          method: 'POST',
          body: JSON.stringify({ name: cleanName, note: note.trim(), region: formRegion, platform: formRegion === 'foreign' ? formPlatform.trim() : '' }),
          signal: controller.signal,
        });
      }
      invalidateVendors();
      invalidateScopes();
      resetForm();
      await load();
    } catch (error: unknown) {
      if (!isAbortError(error)) setErr(errorMessage(error, '厂商保存失败'));
    } finally {
      if (!controller.signal.aborted) setSaving(false);
    }
  }

  async function remove(v: Vendor) {
    if (!canManage) return;
    if (!confirm(`删除厂商「${v.name}」？关联的根域和资产会解除绑定，不会删资产。`)) return;
    setErr('');
    actionRequest.current?.abort();
    const controller = new AbortController();
    actionRequest.current = controller;
    setSaving(true);
    try {
      await api(`/api/vendors/${v.id}`, { method: 'DELETE', signal: controller.signal });
      invalidateVendors();
      invalidateScopes();
      if (editing?.id === v.id) resetForm();
      await load();
    } catch (error: unknown) {
      if (!isAbortError(error)) setErr(errorMessage(error, '厂商删除失败'));
    } finally {
      if (!controller.signal.aborted) setSaving(false);
    }
  }

  useEffect(() => {
    const pages = Math.max(1, Math.ceil(total / size) || 1);
    if (!busy && page > pages) setPage(pages);
  }, [total, size, page, busy]);

  return (
    <div className="space-y-5">
      <PageHeader eyebrow="项目目录 / SRC Projects" title="SRC 厂商" desc="按厂商整理测绘范围，快速进入资产与根域名目录。" actions={<div className="flex items-center gap-2"><span className="flex items-center gap-2 rounded-xl border border-slate-200/80 bg-white px-3 py-2 text-xs text-slate-500"><Building2 size={14} />{total.toLocaleString()} 家厂商</span>{canManage && <Btn variant="primary" onClick={() => { resetForm(); setFormOpen(true); }}><Plus size={14} />新增厂商</Btn>}</div>} />
      {canManage && formOpen && (
        <form onSubmit={onSubmit} className="rounded-lg bg-white border border-slate-200 p-3 flex flex-wrap gap-2">
          <Field required placeholder="厂商名称" value={name} onChange={(e) => setName(e.target.value)} />
          <Field className="flex-1 min-w-[200px]" placeholder="备注（SRC / 内部代号）" value={note} onChange={(e) => setNote(e.target.value)} />
          <Select aria-label="SRC 区域" value={formRegion} onChange={(e) => { const value = e.target.value as 'domestic' | 'foreign'; setFormRegion(value); if (value === 'domestic') setFormPlatform(''); }}><option value="domestic">国内 SRC</option><option value="foreign">国外 SRC</option></Select>
          {formRegion === 'foreign' && <Field list="src-platform-options" placeholder="平台，如 HackerOne" value={formPlatform} onChange={(e) => setFormPlatform(e.target.value)} />}
          <datalist id="src-platform-options">{SRC_PLATFORMS.map((name) => <option key={name} value={name} />)}</datalist>
          <Btn disabled={saving} variant="primary">{saving ? '处理中…' : editing ? '保存修改' : '新增厂商'}</Btn>
          <Btn disabled={saving} type="button" onClick={resetForm}>取消</Btn>
        </form>
      )}
      <ErrorBanner message={err} />
      <Panel padded={false}>
        {/* 搜索放在列表卡片内部，和上面那张「新增厂商」表单卡片分开——
            两者都是一排输入框，挨在一起很容易被当成同一个东西。 */}
        <div className="p-3 border-b border-slate-100 flex flex-wrap items-center gap-2">
          <div className="flex gap-1 rounded-xl bg-slate-100 p-1" aria-label="SRC 区域筛选"><button type="button" onClick={() => { setRegion('all'); setPlatform(''); setPage(1); }} className={region === 'all' ? 'rounded-lg bg-white px-3 py-2 text-xs font-medium text-slate-800 shadow-sm' : 'px-3 py-2 text-xs text-slate-500'}>全部</button><button type="button" onClick={() => { setRegion('domestic'); setPlatform(''); setPage(1); }} className={region === 'domestic' ? 'rounded-lg bg-white px-3 py-2 text-xs font-medium text-slate-800 shadow-sm' : 'px-3 py-2 text-xs text-slate-500'}>国内</button><button type="button" onClick={() => { setRegion('foreign'); setPage(1); }} className={region === 'foreign' ? 'rounded-lg bg-white px-3 py-2 text-xs font-medium text-slate-800 shadow-sm' : 'px-3 py-2 text-xs text-slate-500'}>国外</button></div>
          {region === 'foreign' && <Select aria-label="国外 SRC 平台筛选" value={platform} onChange={(e) => { setPlatform(e.target.value); setPage(1); }}><option value="">全部平台</option>{SRC_PLATFORMS.map((name) => <option key={name} value={name}>{name}</option>)}</Select>}
          <div className="relative flex-1 min-w-[220px]">
            <Search size={14} className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 text-slate-400" />
            <Field
              className="w-full pl-8"
              placeholder="搜索厂商名称 / 备注"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
            />
          </div>
          <span className="text-xs text-slate-500 tabular-nums">{q || region !== 'all' || platform ? `匹配 ${total} 家` : `共 ${total} 家`}</span>
          {search && <Btn type="button" disabled={saving} onClick={() => setSearch('')}>清除</Btn>}
          <div className="flex gap-1 rounded-lg bg-slate-100 p-1" aria-label="厂商展示方式"><button type="button" aria-label="卡片视图" aria-pressed={view === 'cards'} onClick={() => setView('cards')} className={view === 'cards' ? 'rounded-md bg-white p-2 text-accent shadow-sm' : 'p-2 text-slate-400'}><LayoutGrid size={14} /></button><button type="button" aria-label="表格视图" aria-pressed={view === 'table'} onClick={() => setView('table')} className={view === 'table' ? 'rounded-md bg-white p-2 text-accent shadow-sm' : 'p-2 text-slate-400'}><List size={14} /></button></div>
          <Btn type="button" disabled={busy} onClick={() => { invalidateVendors(); void load(); }} aria-label="刷新厂商"><RefreshCw size={13} className={busy ? 'animate-spin' : ''} /></Btn>
        </div>
        <div className="sticky top-14 z-10 flex flex-wrap items-center justify-between gap-2 border-y border-slate-100 bg-white px-4 py-3 text-[11px] text-slate-400"><span>第 {page} / {Math.max(1, Math.ceil(total / size))} 页 · 每页 {size} 家</span><Pager compact disabled={busy || saving} page={page} size={size} total={total} sizeOptions={[18, 30, 60, 90]} onPage={setPage} onSize={(s) => { setSize(s); setPage(1); }} /></div>
        {busy && items.length === 0 ? (
          <LoadingBlock label="正在加载厂商…" />
        ) : items.length === 0 ? (
          q ? (
            <EmptyState title={`没有匹配「${q}」的厂商`} desc="换个关键词试试，或清除搜索查看全部。" />
          ) : (
            <EmptyState title="还没有厂商档案" desc="先建立 SRC 厂商，再把根域绑到对应厂商，资产会自动归户。" />
          )
        ) : view === 'table' ? (
          <div className="overflow-auto">
            <table className="w-full text-sm">
              <thead className="text-xs text-slate-500 bg-slate-50 text-left">
                <tr>
                  <th className="px-4 py-2.5 font-medium">厂商</th>
                  <th className="font-medium">区域</th><th className="font-medium">备注</th>
                  <th className="font-medium">根域</th>
                  {/* 写「条数」是为了跟资产库对得上：那边一行是一个子域，同一子域下的多条资产会并成一行，
                      所以点进去看到的行数总比这个数小，不是漏了数据。 */}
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
                {items.map((v) => (
                  <tr key={v.id} className="border-t border-slate-100">
                    <td className="px-4 py-2">{v.name}</td>
                    <td><span className={v.region === 'foreign' ? 'rounded-full bg-violet-50 px-2 py-1 text-[10px] text-violet-700' : 'rounded-full bg-blue-50 px-2 py-1 text-[10px] text-blue-700'}>{v.region === 'foreign' ? '国外' : '国内'}</span></td><td className="text-slate-500">{v.note || '—'}</td>
                    <td className="tabular-nums">{v.scopes ?? v.roots ?? 0}</td>
                    <td>
                      <Link
                        className="text-accent"
                        to={`/assets?vendor_id=${v.id}`}
                        title={`${v.assets} 条资产，在资产库按子域聚合后行数会更少`}
                      >
                        {v.assets}
                      </Link>
                    </td>
                    <td className="text-xs text-slate-400">{fmtTime(v.created_at)}</td>
                    {canManage && (
                      <td className="px-4 whitespace-nowrap">
                        <button disabled={saving} className="text-xs text-accent mr-3 disabled:opacity-40" onClick={() => startEdit(v)}>编辑</button>
                        <button disabled={saving} className="text-xs text-rose-600 disabled:opacity-40" onClick={() => void remove(v)}>删除</button>
                      </td>
                    )}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : <div className="p-4"><div className="mb-3 flex items-center justify-between text-[11px] text-slate-400"><span>已显示 {items.length} 家厂商</span><span>{region === 'foreign' ? `国外 SRC · ${platformLabel(platform)}` : region === 'domestic' ? '国内 SRC' : '全部区域'}</span></div><div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-4">{items.map((vendor) => <VendorCard key={vendor.id} vendor={vendor} uid={user!.id} canManage={canManage} saving={saving} onEdit={startEdit} onDelete={(item) => void remove(item)} />)}</div></div>}
      </Panel>
      <Pager disabled={busy || saving} page={page} size={size} total={total} sizeOptions={[18, 30, 60, 90]} onPage={setPage} onSize={(s) => { setSize(s); setPage(1); }} />
    </div>
  );
}
