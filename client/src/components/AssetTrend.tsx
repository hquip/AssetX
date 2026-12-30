import { useEffect, useId, useMemo, useRef, useState } from 'react';
import { Activity, CalendarDays } from 'lucide-react';
import { dailyTrend, trendSummary } from '../trend';
import { cls } from '../lib';
import { EmptyState } from './ui';

const number = (value: number) => value.toLocaleString('zh-CN');

export default function AssetTrend({ rows }: { rows: { d: string; c: number }[] }) {
  const [days, setDays] = useState(7);
  const [active, setActive] = useState<number | null>(null);
  const gradient = useId().replace(/:/g, '');
  const chart = useRef<HTMLDivElement>(null);
  const [width, setWidth] = useState(980);
  const points = useMemo(() => dailyTrend(rows, days), [rows, days]);
  const summary = trendSummary(points);
  useEffect(() => {
    const element = chart.current;
    if (!element || typeof ResizeObserver === 'undefined') return;
    const observer = new ResizeObserver(() => setWidth(Math.max(300, Math.floor(element.clientWidth - 16))));
    observer.observe(element);
    return () => observer.disconnect();
  }, [summary.available]);
  const max = Math.max(1, ...points.map((p) => p.value ?? 0));
  const left = 52, right = width - 24, baseline = 190, top = 20;
  const x = (i: number) => left + i / (days - 1) * (right - left);
  const y = (value: number) => baseline - value / max * (baseline - top);
  const segments: { x: number; y: number }[][] = [];
  let current: { x: number; y: number }[] = [];
  points.forEach((p, i) => {
    if (p.value === null) { if (current.length) segments.push(current); current = []; }
    else current.push({ x: x(i), y: y(p.value) });
  });
  if (current.length) segments.push(current);
  const selected = active === null ? null : points[active];
  const tooltipWidth = chart.current?.clientWidth || width;
  const tooltipLeft = active === null ? 8 : Math.max(8, Math.min(tooltipWidth - 184, x(active) / width * (tooltipWidth - 16) - 80));

  return (
    <section className="rounded-2xl border border-slate-200/80 bg-white p-5 shadow-sm sm:p-6" aria-label="新增资产趋势">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h3 className="flex items-center gap-2 text-sm font-semibold text-slate-900"><Activity size={16} />近 {days} 天新增趋势</h3>
          <p className="mt-1 text-xs leading-5 text-slate-500">按资产首次入库日期统计，日期使用 UTC。</p>
        </div>
        <div className="flex items-center gap-1 rounded-lg bg-slate-100 p-1" aria-label="趋势时间范围">
          {[7, 14].map((n) => <button key={n} type="button" aria-pressed={days === n} onClick={() => { setDays(n); setActive(null); }} className={cls('rounded-md px-3 py-1.5 text-xs', days === n ? 'bg-white font-medium text-slate-800 shadow-sm' : 'text-slate-500 hover:text-slate-800')}>{n} 天</button>)}
        </div>
      </div>
      <div className="mt-4 grid gap-3 sm:grid-cols-2">
        <div className="rounded-xl border border-slate-200/70 px-4 py-3"><div className="flex items-center gap-2 text-xs text-slate-500"><span className="h-1.5 w-1.5 rounded-full bg-emerald-600" />区间新增资产</div><div className="mt-1 text-xl font-semibold tabular-nums text-slate-900">{summary.available ? number(summary.total) : '—'}</div><div className="mt-1 text-[11px] text-slate-400">已返回日期的新增记录合计</div></div>
        <div className="rounded-xl border border-slate-200/70 px-4 py-3"><div className="flex items-center gap-2 text-xs text-slate-500"><CalendarDays size={12} />统计覆盖日期</div><div className="mt-1 text-xl font-semibold tabular-nums text-slate-900">{summary.available}<span className="ml-1 text-sm font-normal text-slate-400">/ {days} 天</span></div><div className="mt-1 text-[11px] text-slate-400">未返回的日期显示为暂无记录</div></div>
      </div>
      {!summary.available ? <EmptyState title="这个时间范围暂无新增统计" desc="切换到 14 天，或在采集结果入库后刷新查看。" /> : (
        <div ref={chart} className="relative mt-5 rounded-xl border border-slate-100 px-2 pb-1 pt-3" onMouseLeave={(event) => {
          if (!event.currentTarget.contains(event.currentTarget.ownerDocument.activeElement)) setActive(null);
        }}>
          <div className="px-2 text-[11px] text-slate-500">新增资产 · 记录数</div>
          <svg viewBox={`0 0 ${width} 228`} className="mt-2 h-56 w-full sm:h-64" role="img" aria-label={`近${days}天新增资产折线图，${summary.available}天有统计`}>
            <defs><linearGradient id={gradient} x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stopColor="#4a9377" stopOpacity=".13" /><stop offset="100%" stopColor="#4a9377" stopOpacity="0" /></linearGradient></defs>
            {[0, 1, 2, 3].map((tick) => { const value = max * tick / 3; return <g key={tick}><line x1={left} x2={right} y1={y(value)} y2={y(value)} stroke="#edf0f4" strokeDasharray="3 5" /><text x={left - 10} y={y(value) + 4} textAnchor="end" fontSize="10" fill="#94a3b8">{number(Math.round(value))}</text></g>; })}
            {segments.map((segment, i) => <g key={i}>
              {segment.length > 1 && <path d={`M ${segment[0].x},${baseline} L ${segment.map((p) => `${p.x},${p.y}`).join(' L ')} L ${segment[segment.length - 1].x},${baseline} Z`} fill={`url(#${gradient})`} />}
              <path d={`M ${segment.map((p) => `${p.x},${p.y}`).join(' L ')}`} fill="none" stroke="#4a9377" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round" />
            </g>)}
            {points.map((point, i) => <g key={point.date}>
              {point.value !== null && <circle cx={x(i)} cy={y(point.value)} r={active === i ? 5 : 3} fill="#4a9377" stroke="white" strokeWidth="2" />}
              {(i === 0 || i === days - 1 || i % 2 === 0) && <text x={x(i)} y="215" fontSize="10" textAnchor="middle" fill="#94a3b8">{point.date.slice(5).replace('-', '/')}</text>}
              <rect x={x(i) - 24} y={top} width="48" height={baseline - top} fill="transparent" tabIndex={0} role="button" aria-label={`${point.date}：${point.value === null ? '暂无记录' : `新增 ${point.value} 条`}`} onMouseEnter={() => setActive(i)} onFocus={() => setActive(i)} onBlur={() => setActive(null)} onClick={() => setActive(i)} onKeyDown={(event) => {
                if (event.key === 'Enter' || event.key === ' ') { event.preventDefault(); setActive(i); }
                if (event.key === 'ArrowRight' || event.key === 'ArrowLeft') {
                  event.preventDefault();
                  const nodes = event.currentTarget.ownerSVGElement?.querySelectorAll<SVGRectElement>('rect[role="button"]');
                  nodes?.[Math.max(0, Math.min(days - 1, i + (event.key === 'ArrowRight' ? 1 : -1)))]?.focus();
                }
              }} className="outline-none" />
            </g>)}
            {active !== null && <line x1={x(active)} x2={x(active)} y1={top} y2={baseline} stroke="#94a3b8" strokeDasharray="4 4" pointerEvents="none" />}
          </svg>
          {selected && <div role="status" className="pointer-events-none absolute top-10 z-10 w-44 rounded-xl border border-slate-200 bg-white p-3 text-xs shadow-lg" style={{ left: tooltipLeft }}><div className="font-medium text-slate-800">{selected.date}</div><div className="mt-2 flex justify-between text-slate-500"><span>新增资产</span><span className="font-semibold text-emerald-700">{selected.value === null ? '暂无记录' : `${number(selected.value)} 条`}</span></div></div>}
        </div>
      )}
    </section>
  );
}
