import { useEffect, useMemo, useRef, useState } from 'react';
import { ChevronDown, Search, X } from 'lucide-react';
import { api, isAbortError, qs } from '../api';
import { getScopePage } from '../referenceData';
import { cls } from '../lib';
import type { PageResult, Scope } from '../types';

export interface ScopeOption {
  value: string;
  label: string;
}

const DEBOUNCE_MS = 250;
const PAGE_SIZE = 50;

/**
 * 可搜索的根域选择器。
 *
 * 为什么不用原生 <select>：根域名有 3 万多个、其中 2.4 万个挂着资产，一次性
 * 渲染成 <option> 会让浏览器直接卡死弹「此页面没有响应」。这里改成按需搜索——
 * 任何时刻 DOM 里最多几十个节点。
 *
 * leading 是固定在列表最前、不参与搜索的特殊项（如「全部根域」「保持不变」
 * 「清除范围」），它们的 value 由调用方自定义。
 */
export function ScopeSelect({
  value,
  onChange,
  leading = [],
  className = '',
  disabled = false,
}: {
  value: string;
  onChange: (value: string) => void;
  leading?: ScopeOption[];
  className?: string;
  disabled?: boolean;
}) {
  const [open, setOpen] = useState(false);
  const [q, setQ] = useState('');
  const [items, setItems] = useState<Scope[]>([]);
  const [total, setTotal] = useState(0);
  const [loading, setLoading] = useState(false);
  const [labels, setLabels] = useState<Record<string, string>>({});
  const boxRef = useRef<HTMLDivElement>(null);
  const inputRef = useRef<HTMLInputElement>(null);
  const asked = useRef<Set<string>>(new Set());

  function remember(list: Scope[]) {
    if (!list.length) return;
    setLabels((prev) => {
      const next = { ...prev };
      for (const s of list) next[String(s.id)] = s.domain;
      return next;
    });
  }

  const leadingLabel = useMemo(
    () => leading.find((o) => o.value === value)?.label,
    [leading, value],
  );
  const display = leadingLabel ?? labels[value] ?? (value ? `根域 #${value}` : '');

  // 只知道 scope_id、不知道名字时（分享/刷新链接进来），按 id 回填一次
  useEffect(() => {
    if (!value || leadingLabel || labels[value] || asked.current.has(value)) return;
    asked.current.add(value);
    let aborted = false;
    api<PageResult<Scope>>(`/api/scopes${qs({ id: value, page: 1, size: 1 })}`)
      .then((r) => { if (!aborted) remember(Array.isArray(r.items) ? r.items : []); })
      .catch(() => {});
    return () => { aborted = true; };
  }, [value, leadingLabel, labels]);

  // 展开后防抖搜索；折叠时不查
  useEffect(() => {
    if (!open) return;
    const controller = new AbortController();
    setLoading(true);
    const timer = setTimeout(() => {
      getScopePage(1, PAGE_SIZE, q.trim(), controller.signal)
        .then((r) => {
          const list = Array.isArray(r.items) ? r.items : [];
          setItems(list);
          setTotal(r.total || list.length);
          remember(list);
        })
        .catch((e: unknown) => { if (!isAbortError(e)) { setItems([]); setTotal(0); } })
        .finally(() => { if (!controller.signal.aborted) setLoading(false); });
    }, DEBOUNCE_MS);
    return () => { controller.abort(); clearTimeout(timer); };
  }, [open, q]);

  useEffect(() => { if (open) inputRef.current?.focus(); }, [open]);

  // 点击弹层外或按 Esc 关闭
  useEffect(() => {
    if (!open) return;
    const onDown = (e: MouseEvent) => {
      if (boxRef.current && !boxRef.current.contains(e.target as Node)) setOpen(false);
    };
    const onKey = (e: KeyboardEvent) => { if (e.key === 'Escape') setOpen(false); };
    document.addEventListener('mousedown', onDown);
    document.addEventListener('keydown', onKey);
    return () => {
      document.removeEventListener('mousedown', onDown);
      document.removeEventListener('keydown', onKey);
    };
  }, [open]);

  function pick(v: string) {
    onChange(v);
    setOpen(false);
    setQ('');
  }

  const placeholder = leading[0]?.label ?? '选择根域';

  return (
    <div ref={boxRef} className={cls('relative', className)}>
      <button
        type="button"
        disabled={disabled}
        onClick={() => setOpen((v) => !v)}
        className="flex w-full items-center gap-1.5 rounded-md border border-slate-200 bg-white px-3 py-1.5 text-left text-sm text-slate-800 outline-none focus:border-blue-500 disabled:opacity-50"
      >
        <span className={cls('min-w-0 flex-1 truncate', !display && 'text-slate-400')}>
          {display || placeholder}
        </span>
        <ChevronDown size={14} className="shrink-0 text-slate-400" />
      </button>

      {open && (
        <div className="absolute z-30 mt-1 w-full min-w-[240px] overflow-hidden rounded-md border border-slate-200 bg-white shadow-lg">
          <div className="relative border-b border-slate-100 p-2">
            <Search size={14} className="pointer-events-none absolute left-4 top-1/2 -translate-y-1/2 text-slate-400" />
            <input
              ref={inputRef}
              value={q}
              onChange={(e) => setQ(e.target.value)}
              placeholder="输入根域名搜索…"
              className="w-full rounded-md border border-slate-200 bg-white py-1.5 pl-8 pr-7 text-sm outline-none focus:border-blue-500"
            />
            {q && (
              <button type="button" aria-label="清空搜索" onClick={() => setQ('')} className="absolute right-4 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-600">
                <X size={13} />
              </button>
            )}
          </div>
          <div className="max-h-64 overflow-y-auto py-1">
            {leading.map((o) => (
              <button
                key={o.value || '__all__'}
                type="button"
                onClick={() => pick(o.value)}
                className={cls('block w-full truncate px-3 py-1.5 text-left text-sm hover:bg-slate-50', o.value === value ? 'font-medium text-accent' : 'text-slate-600')}
              >
                {o.label}
              </button>
            ))}
            {leading.length > 0 && <div className="my-1 border-t border-slate-100" />}
            {loading ? (
              <div className="px-3 py-3 text-center text-xs text-slate-400">搜索中…</div>
            ) : items.length === 0 ? (
              <div className="px-3 py-3 text-center text-xs text-slate-400">{q ? '没有匹配的根域' : '暂无根域'}</div>
            ) : (
              items.map((s) => (
                <button
                  key={s.id}
                  type="button"
                  onClick={() => pick(String(s.id))}
                  className={cls('flex w-full items-baseline gap-1 px-3 py-1.5 text-left hover:bg-slate-50', String(s.id) === value ? 'bg-blue-50' : '')}
                >
                  <span className="truncate font-mono text-xs text-slate-800">{s.domain}</span>
                  {s.vendor_name && <span className="shrink-0 text-[11px] text-slate-400">· {s.vendor_name}</span>}
                </button>
              ))
            )}
            {!loading && total > items.length && (
              <div className="px-3 py-2 text-center text-[11px] text-slate-400">仅显示前 {items.length}／共 {total} 条，输入关键词缩小范围</div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}

export default ScopeSelect;
