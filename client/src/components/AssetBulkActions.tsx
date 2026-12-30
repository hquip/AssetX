import { useState } from 'react';
import { Pencil, Tags, Trash2, X } from 'lucide-react';
import { api, errorMessage } from '../api';
import type { Vendor } from '../types';
import { Btn, ErrorBanner, Field, Select } from './ui';
import { ScopeSelect } from './ScopeSelect';

type BulkResult = { ok: true; matched: number; updated?: number; deleted?: number };

const SCOPE_BULK_LEADING = [
  { value: '__unchanged__', label: '保持不变' },
  { value: '__clear__', label: '清除范围' },
];

export function AssetBulkActions({
  hosts,
  vendors,
  onClear,
  onDone,
}: {
  hosts: string[];
  vendors: Vendor[];
  onClear: () => void;
  onDone: (message: string) => void;
}) {
  const [open, setOpen] = useState(false);
  const [applyTags, setApplyTags] = useState(false);
  const [tags, setTags] = useState('');
  const [tagMode, setTagMode] = useState<'add' | 'remove' | 'replace'>('add');
  const [vendor, setVendor] = useState('__unchanged__');
  const [scope, setScope] = useState('__unchanged__');
  const [risk, setRisk] = useState('__unchanged__');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [confirmDelete, setConfirmDelete] = useState(false);

  async function submit(action: 'update' | 'delete') {
    setBusy(true);
    setError('');
    try {
      const payload: Record<string, unknown> = { hosts, action };
      if (action === 'update') {
        if (applyTags) {
          payload.tags = [...new Set(tags.split(',').map((tag) => tag.trim()).filter(Boolean))];
          payload.tag_mode = tagMode;
        }
        if (vendor !== '__unchanged__') payload.vendor_id = vendor === '__clear__' ? null : Number(vendor);
        if (scope !== '__unchanged__') payload.scope_id = scope === '__clear__' ? null : Number(scope);
        if (risk !== '__unchanged__') payload.risk = risk;
        if (Object.keys(payload).length === 2) {
          setError('至少选择一个修改项');
          return;
        }
      }
      const result = await api<BulkResult>('/api/assets/bulk', { method: 'POST', body: JSON.stringify(payload) });
      setOpen(false);
      setConfirmDelete(false);
      onDone(action === 'delete' ? `已删除 ${result.deleted ?? result.matched} 条资产记录` : `已更新 ${result.updated ?? result.matched} 条资产记录`);
    } catch (err: unknown) {
      setError(errorMessage(err, action === 'delete' ? '批量删除失败' : '批量修改失败'));
    } finally {
      setBusy(false);
    }
  }

  return (
    <>
      <div className="flex w-full flex-wrap items-center gap-2 border-t border-slate-100 pt-3 text-xs sm:w-auto sm:border-0 sm:pt-0">
        <span className="font-medium text-slate-700">已选 {hosts.length} 个站点</span>
        <Btn onClick={() => { setOpen(true); setError(''); }}><Pencil size={13} /> 批量编辑</Btn>
        <button type="button" title="清除选择" aria-label="清除选择" onClick={onClear} className="p-1 text-slate-400 hover:text-slate-700"><X size={15} /></button>
      </div>

      {open && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/30 p-3 sm:p-6" onMouseDown={() => !busy && setOpen(false)}>
          <div role="dialog" aria-modal="true" aria-label="批量编辑资产" className="max-h-[92vh] w-full max-w-lg overflow-y-auto rounded-lg border border-slate-200 bg-white p-4 shadow-xl sm:p-5" onMouseDown={(event) => event.stopPropagation()}>
            <div className="mb-4 flex items-center justify-between gap-3"><div><div className="text-sm font-semibold text-slate-900">批量编辑资产</div><div className="mt-0.5 text-xs text-slate-500">{hosts.length} 个站点</div></div><button type="button" title="关闭" aria-label="关闭" disabled={busy} onClick={() => setOpen(false)} className="p-1 text-slate-400 hover:text-slate-700"><X size={17} /></button></div>
            <div className="space-y-4">
              <label className="flex items-center gap-2 text-xs font-medium text-slate-700"><input type="checkbox" checked={applyTags} onChange={(event) => setApplyTags(event.target.checked)} /> 修改标签</label>
              {applyTags && <div className="grid gap-2 sm:grid-cols-[130px_minmax(0,1fr)]"><Select value={tagMode} onChange={(event) => setTagMode(event.target.value as typeof tagMode)}><option value="add">追加标签</option><option value="remove">移除标签</option><option value="replace">替换标签</option></Select><Field value={tags} onChange={(event) => setTags(event.target.value)} placeholder="多个标签用逗号分隔" /></div>}
              <div className="grid gap-3 sm:grid-cols-2">
                <label className="space-y-1"><span className="text-xs font-medium text-slate-700">风险</span><Select className="w-full" value={risk} onChange={(event) => setRisk(event.target.value)}><option value="__unchanged__">保持不变</option><option value="critical">严重</option><option value="high">高危</option><option value="medium">中危</option><option value="low">低危</option><option value="info">信息</option></Select></label>
                <label className="space-y-1"><span className="text-xs font-medium text-slate-700">厂商</span><Select className="w-full" value={vendor} onChange={(event) => setVendor(event.target.value)}><option value="__unchanged__">保持不变</option><option value="__clear__">清除厂商</option>{vendors.map((item) => <option key={item.id} value={item.id}>{item.name}</option>)}</Select></label>
                <label className="space-y-1 sm:col-span-2"><span className="text-xs font-medium text-slate-700">根域范围</span><ScopeSelect value={scope} onChange={setScope} leading={SCOPE_BULK_LEADING} /></label>
              </div>
              <ErrorBanner message={error} />
              <div className="flex flex-wrap items-center gap-2 border-t border-slate-100 pt-4">
                {!confirmDelete ? <Btn variant="danger" disabled={busy} onClick={() => setConfirmDelete(true)}><Trash2 size={13} /> 删除所选</Btn> : <Btn variant="danger" disabled={busy} className="border border-rose-200 bg-rose-50" onClick={() => void submit('delete')}><Trash2 size={13} /> 确认删除</Btn>}
                {confirmDelete && <button type="button" disabled={busy} onClick={() => setConfirmDelete(false)} className="text-xs text-slate-500">取消删除</button>}
                <div className="ml-auto flex gap-2"><Btn disabled={busy} onClick={() => setOpen(false)}>取消</Btn><Btn variant="primary" disabled={busy} onClick={() => void submit('update')}><Tags size={13} /> {busy ? '处理中…' : '应用修改'}</Btn></div>
              </div>
            </div>
          </div>
        </div>
      )}
    </>
  );
}
