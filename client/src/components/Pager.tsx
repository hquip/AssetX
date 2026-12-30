import { useState } from 'react';
import { ChevronLeft, ChevronRight, ChevronsLeft, ChevronsRight } from 'lucide-react';
import { pageButtons } from '../pagination';

export const PAGE_SIZES = [10, 20, 30, 40, 50, 60, 70, 80, 90, 100] as const;

export function Pager({
  page,
  size,
  total,
  disabled = false,
  onPage,
  onSize,
  sizeOptions = PAGE_SIZES,
  compact = false,
}: {
  page: number;
  size: number;
  total: number;
  disabled?: boolean;
  onPage: (page: number) => void;
  onSize: (size: number) => void;
  sizeOptions?: readonly number[];
  compact?: boolean;
}) {
  const pages = Math.max(1, Math.ceil((total || 0) / Math.max(1, size)));
  // 输入框空着时显示当前页(靠 placeholder)，一旦开始输入就显示输入内容。
  // 不做成受控地跟着 page 走，否则用户打到一半会被翻页结果覆盖掉。
  const [draft, setDraft] = useState('');

  function jump(raw: string) {
    setDraft('');
    const n = Math.trunc(Number(raw));
    if (!Number.isFinite(n) || n < 1) return;
    // 超出末页就钉在末页 —— 输个 999 得到一页空列表不是用户想要的。
    const target = Math.min(n, pages);
    if (target !== page) onPage(target);
  }

  const navBtn = 'p-1 rounded-md border border-slate-200 disabled:opacity-30 hover:bg-slate-50';

  if (compact) return (
    <nav aria-label="厂商翻页" className="flex items-center gap-1 text-xs">
      <button type="button" aria-label="上一页" title="上一页" disabled={disabled || page <= 1} onClick={() => onPage(page - 1)} className={navBtn}><ChevronLeft size={15} /></button>
      {pageButtons(page, pages).map((value, index) => value === 'gap'
        ? <span key={`gap-${index}`} className="px-1 text-slate-400">…</span>
        : <button key={value} type="button" aria-label={`第 ${value} 页`} aria-current={page === value ? 'page' : undefined} disabled={disabled} onClick={() => onPage(value)} className={`min-w-7 rounded-lg border px-2 py-1 tabular-nums disabled:opacity-50 ${page === value ? 'border-blue-200 bg-blue-50 font-medium text-accent' : 'border-slate-200 bg-white text-slate-500 hover:bg-slate-50'}`}>{value}</button>)}
      <button type="button" aria-label="下一页" title="下一页" disabled={disabled || page >= pages} onClick={() => onPage(page + 1)} className={navBtn}><ChevronRight size={15} /></button>
    </nav>
  );

  return (
    <div className="flex flex-wrap items-center justify-between gap-3 text-sm text-slate-500">
      <div className="flex items-center gap-2">
        <span className="text-xs">每页</span>
        <select
          className="px-2 py-1 rounded-md bg-white border border-slate-200 text-sm disabled:opacity-50"
          disabled={disabled}
          value={size}
          onChange={(e) => onSize(Number(e.target.value))}
        >
          {[...new Set([size, ...sizeOptions])].sort((a, b) => a - b).map((n) => (
            <option key={n} value={n}>{n}</option>
          ))}
        </select>
        <span className="text-xs">共 {total} 条</span>
      </div>
      <div className="flex items-center gap-1.5">
        <button
          type="button"
          title="第一页"
          aria-label="第一页"
          disabled={disabled || page <= 1}
          onClick={() => onPage(1)}
          className={navBtn}
        >
          <ChevronsLeft size={16} />
        </button>
        <button
          type="button"
          title="上一页"
          aria-label="上一页"
          disabled={disabled || page <= 1}
          onClick={() => onPage(page - 1)}
          className={navBtn}
        >
          <ChevronLeft size={16} />
        </button>
        <input
          type="text"
          inputMode="numeric"
          aria-label={`跳转页码，当前第 ${page} 页，共 ${pages} 页`}
          title="输入页码后回车跳转"
          disabled={disabled}
          value={draft}
          placeholder={String(page)}
          onChange={(e) => setDraft(e.target.value.replace(/\D/g, '').slice(0, 7))}
          onKeyDown={(e) => {
            if (e.key === 'Enter') jump(draft);
            if (e.key === 'Escape') setDraft('');
          }}
          onBlur={() => { if (draft) jump(draft); }}
          className="w-14 rounded-md border border-slate-200 bg-white px-2 py-1 text-center text-xs tabular-nums text-slate-800 outline-none placeholder:text-slate-500 focus:border-blue-500 disabled:opacity-50"
        />
        <span className="tabular-nums text-xs">/ {pages}</span>
        <button
          type="button"
          title="下一页"
          aria-label="下一页"
          disabled={disabled || page >= pages}
          onClick={() => onPage(page + 1)}
          className={navBtn}
        >
          <ChevronRight size={16} />
        </button>
        <button
          type="button"
          title="最后一页"
          aria-label="最后一页"
          disabled={disabled || page >= pages}
          onClick={() => onPage(pages)}
          className={navBtn}
        >
          <ChevronsRight size={16} />
        </button>
      </div>
    </div>
  );
}
