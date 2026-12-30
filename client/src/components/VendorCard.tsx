import { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { ArrowRight, Building2, Check, Database, Globe2, Pencil, Search, Trash2 } from 'lucide-react';
import { api, isAbortError, qs } from '../api';
import { fmtTime } from '../lib';
import type { Scope, Vendor } from '../types';
import { rememberVendor } from '../recentVendors';
import { platformLabel } from '../platforms';

export default function VendorCard({ vendor, uid, canManage, saving, onEdit, onDelete }: {
  vendor: Vendor; uid: number; canManage: boolean; saving: boolean;
  onEdit: (vendor: Vendor) => void; onDelete: (vendor: Vendor) => void;
}) {
  const [preview, setPreview] = useState<Scope[]>([]);
  const [loading, setLoading] = useState(false);
  const [failed, setFailed] = useState(false);
  const count = vendor.scopes ?? vendor.roots ?? 0;
  useEffect(() => {
    if (!count) { setPreview([]); return; }
    const controller = new AbortController();
    setLoading(true); setFailed(false);
    // Only three preview rows, never the full root-domain catalogue.
    api<{ items: Scope[] }>(`/api/scopes${qs({ vendor_id: vendor.id, page: 1, size: 3 })}`, { signal: controller.signal })
      .then((result) => { if (!controller.signal.aborted) setPreview((result.items || []).slice(0, 3)); })
      .catch((error: unknown) => { if (!isAbortError(error)) setFailed(true); })
      .finally(() => { if (!controller.signal.aborted) setLoading(false); });
    return () => controller.abort();
  }, [vendor.id, count]);
  const remember = () => rememberVendor(uid, { id: vendor.id, name: vendor.name });
  return (
    <article className="group flex min-w-0 flex-col rounded-2xl border border-slate-200/80 bg-white p-4 shadow-sm transition-colors hover:border-blue-300" aria-label={`SRC 厂商 ${vendor.name}`}>
      <div className="flex items-start justify-between gap-2">
        <div className="flex min-w-0 items-center gap-2.5"><span className="flex h-9 w-9 shrink-0 items-center justify-center rounded-xl border border-slate-100 bg-slate-50 text-accent"><Building2 size={17} /></span><div className="min-w-0"><h3 className="truncate text-sm font-semibold text-slate-900" title={vendor.name}>{vendor.name}</h3><p className="mt-0.5 text-[11px] text-slate-400">SRC 厂商</p></div></div>
        <span className="flex shrink-0 items-center gap-1 rounded-full border border-emerald-200/70 bg-emerald-50 px-2 py-1 text-[10px] text-emerald-700"><Check size={10} />已收录</span>
      </div>
      <div className="mt-3 flex flex-wrap gap-1.5"><span className={vendor.region === 'foreign' ? 'inline-flex rounded-full bg-violet-50 px-2 py-1 text-[10px] text-violet-700' : 'inline-flex rounded-full bg-blue-50 px-2 py-1 text-[10px] text-blue-700'}>{vendor.region === 'foreign' ? '国外 SRC' : '国内 SRC'}</span>{vendor.region === 'foreign' && <span className="inline-flex rounded-full bg-amber-50 px-2 py-1 text-[10px] text-amber-700">{platformLabel(vendor.platform)}</span>}</div>
      {vendor.note && <p className="mt-3 line-clamp-2 text-xs leading-5 text-slate-500" title={vendor.note}>{vendor.note}</p>}
      <div className="mt-4 min-h-[110px] flex-1 rounded-xl border border-slate-100 bg-slate-50/80 p-3">
        <div className="mb-2.5 flex items-center justify-between text-[11px]"><span className="flex items-center gap-1.5 text-slate-500"><Globe2 size={12} />根域范围</span><span className="font-medium text-slate-700">{count.toLocaleString()} <span className="font-normal text-slate-400">项</span></span></div>
        <div className="flex flex-wrap gap-1.5">
          {loading && <span className="text-[11px] text-slate-400">加载范围…</span>}
          {!loading && !count && <span className="text-[11px] text-slate-400">尚未登记根域名</span>}
          {!loading && failed && <span className="text-[11px] text-slate-400">可进入完整范围查看</span>}
          {!loading && preview.map((scope) => <Link key={scope.id} to={`/assets?scope_id=${scope.id}`} onClick={remember} className="max-w-full truncate rounded-md border border-slate-200/70 bg-white px-2 py-1 text-[10px] text-slate-600 hover:border-blue-200 hover:text-accent" title={scope.domain}>{scope.domain}</Link>)}
          {!loading && count > preview.length && preview.length > 0 && <Link to={`/scopes?vendor_id=${vendor.id}`} onClick={remember} className="rounded-md bg-blue-50 px-2 py-1 text-[10px] text-accent">+{count - preview.length}</Link>}
        </div>
        <Link to={`/scopes?vendor_id=${vendor.id}`} onClick={remember} className="mt-3 flex items-center gap-1.5 text-[11px] font-medium text-accent"><Search size={11} />查看完整范围<ArrowRight size={11} /></Link>
      </div>
      <div className="mt-4 flex items-center justify-between gap-2 border-t border-slate-100 pt-3">
        <div className="flex min-w-0 items-center gap-1.5 text-[11px] text-slate-400"><Database size={12} /><span><b className="font-medium tabular-nums text-slate-600">{vendor.assets.toLocaleString()}</b> 条资产</span></div>
        <Link to={`/assets?vendor_id=${vendor.id}`} onClick={remember} className="flex items-center gap-1.5 rounded-lg border border-slate-200/80 px-2.5 py-1.5 text-[11px] font-medium text-slate-700 hover:bg-slate-50">查看资产<ArrowRight size={12} /></Link>
      </div>
      <div className="mt-3 flex items-center justify-between gap-2 text-[10px] text-slate-400"><span title={fmtTime(vendor.created_at)}>收录于 {fmtTime(vendor.created_at).split(' ')[0]}</span>{canManage && <div className="flex gap-2"><button type="button" aria-label={`编辑 ${vendor.name}`} title="编辑厂商" disabled={saving} onClick={() => onEdit(vendor)} className="rounded p-1 hover:bg-slate-50 hover:text-accent disabled:opacity-40"><Pencil size={12} /></button><button type="button" aria-label={`删除 ${vendor.name}`} title="删除厂商" disabled={saving} onClick={() => onDelete(vendor)} className="rounded p-1 hover:bg-rose-50 hover:text-rose-600 disabled:opacity-40"><Trash2 size={12} /></button></div>}</div>
    </article>
  );
}
