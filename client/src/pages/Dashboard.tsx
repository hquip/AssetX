import { useCallback, useEffect, useRef, useState } from 'react';
import { Link } from 'react-router-dom';
import { ArrowRight, Building2, Clock3, Database, Globe2, ListChecks, Network, RefreshCw, ShieldAlert } from 'lucide-react';
import { api, errorMessage, isAbortError } from '../api';
import { useAuth } from '../auth';
import type { Overview } from '../types';
import { RISK_LABEL, TYPE_LABEL, cls, fmtTime } from '../lib';
import { taskPresentation } from '../taskState';
import { rememberVendor } from '../recentVendors';
import { Btn, EmptyState, ErrorBanner, LoadingBlock, PageHeader, Panel, PanelTitle } from '../components/ui';
import AssetTrend from '../components/AssetTrend';

const number = (value: number) => Number(value || 0).toLocaleString('zh-CN');

function Metric({ label, value, hint, icon: Icon, to }: { label: string; value: number; hint: string; icon: typeof Database; to: string }) {
  return <Link to={to} className="flex flex-col items-start gap-3 rounded-2xl border border-slate-200/80 bg-white p-4 shadow-sm transition-colors hover:border-blue-300 sm:flex-row sm:items-center sm:gap-3.5 sm:p-5"><span className="flex h-9 w-9 shrink-0 items-center justify-center rounded-xl border border-slate-100 bg-slate-50 text-accent sm:h-11 sm:w-11"><Icon size={19} strokeWidth={1.7} /></span><div className="min-w-0"><div className="text-xs text-slate-500">{label}</div><div className="mt-1 text-lg font-semibold tracking-tight tabular-nums text-slate-950 sm:text-2xl">{number(value)}</div><div className="mt-1 text-[10px] text-slate-400">{hint}</div></div></Link>;
}

export default function Dashboard() {
  const { user } = useAuth();
  const [data, setData] = useState<Overview | null>(null);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const [readAt, setReadAt] = useState('');
  const request = useRef<AbortController | null>(null);
  const load = useCallback(async () => {
    request.current?.abort();
    const controller = new AbortController(); request.current = controller;
    setBusy(true); setError('');
    try {
      const result = await api<Overview>('/api/stats/overview', { signal: controller.signal });
      if (!controller.signal.aborted) { setData(result); setReadAt(new Date().toISOString()); }
    } catch (e: unknown) { if (!isAbortError(e)) setError(errorMessage(e, '总览加载失败')); }
    finally { if (!controller.signal.aborted) setBusy(false); }
  }, []);
  useEffect(() => { void load(); return () => request.current?.abort(); }, [load]);
  useEffect(() => {
    const timer = window.setInterval(() => {
      if (document.visibilityState === 'visible' && !request.current?.signal.aborted) void load();
    }, 30_000);
    return () => window.clearInterval(timer);
  }, [load]);
  const scoped = Boolean(data?.scoped);
  const types = data?.byType || [];
  const count = (...names: string[]) => types.filter((item) => names.includes(item.type)).reduce((sum, item) => sum + item.c, 0);
  const risks = ['critical', 'high', 'medium', 'low', 'info'].map((risk) => ({ risk, count: data?.riskMap?.[risk] || 0 }));
  const riskColors: Record<string, string> = { critical: '#d77788', high: '#df9b6b', medium: '#d3b55d', low: '#67a78a', info: '#a7b4c5' };
  return (
    <div className="space-y-5 sm:space-y-6">
      <PageHeader eyebrow="资产态势 / Overview" title="资产数据概览" desc="集中查看资产规模、风险分布与采集动态。" actions={<div className="flex flex-wrap items-center gap-2">{readAt && <span className="flex items-center gap-1.5 rounded-full border border-slate-200 bg-white px-3 py-1.5 text-[10px] text-slate-500"><Clock3 size={11} />读取时间：{fmtTime(readAt)}</span>}<Btn disabled={busy} onClick={() => void load()}><RefreshCw size={13} className={busy ? 'animate-spin' : ''} />刷新</Btn></div>} />
      <ErrorBanner message={error} />
      {!data ? <LoadingBlock label="正在读取资产态势…" /> : scoped && data.vendors === 0 ? (
        <Panel><EmptyState title="还没有选择 SRC" desc="到「系统设置 → 我的 SRC」挑选厂商后，这里将显示你的资产态势。" action={<Link to="/settings" className="text-sm text-accent">去选择 SRC<ArrowRight size={13} className="ml-1 inline" /></Link>} /></Panel>
      ) : <>
        <div className="flex flex-wrap items-center gap-x-5 gap-y-2 text-xs text-slate-500">
          <Link to="/vendors" className="flex items-center gap-1.5 hover:text-accent"><Building2 size={13} />{scoped ? '我的 SRC' : '收录厂商'} <b className="font-medium text-slate-700">{number(data.vendors)}</b></Link>
          <Link to="/scopes" className="flex items-center gap-1.5 hover:text-accent"><Globe2 size={13} />根域范围 <b className="font-medium text-slate-700">{number(data.scopes)}</b></Link>
          <Link to="/assets?q=risk%3Ahigh%20OR%20risk%3Acritical" className="flex items-center gap-1.5 text-amber-700"><ShieldAlert size={13} />高危及以上 <b className="font-medium">{number(data.high)}</b></Link>
          {!scoped && <Link to="/tasks" className="flex items-center gap-1.5 hover:text-accent"><ListChecks size={13} />采集任务 <b className="font-medium text-slate-700">{number(data.tasks)}</b></Link>}
          {scoped && <Link to="/settings" className="ml-auto text-accent">调整我的 SRC<ArrowRight size={12} className="ml-1 inline" /></Link>}
        </div>
        <div className="grid grid-cols-2 gap-3 xl:grid-cols-4">
          <Metric label="资产总量" value={data.total} hint="当前可见的资产记录总数" icon={Database} to="/assets" />
          <Metric label="Web 资产" value={count('web')} hint="按 Web 记录统计，含不同端口" icon={Globe2} to="/assets?q=type%3Aweb" />
          <Metric label="域名资产" value={count('domain', 'subdomain')} hint="根域与子域记录合计" icon={Network} to="/assets?q=type%3Adomain%20OR%20type%3Asubdomain" />
          <Metric label="IP 资产" value={count('ip')} hint="按 IP 类型资产记录统计" icon={ShieldAlert} to="/assets?q=type%3Aip" />
        </div>
        {!scoped && <AssetTrend rows={data.trend || []} />}
        <div className={cls('grid grid-cols-1 gap-5', scoped ? 'xl:grid-cols-2' : 'xl:grid-cols-[1.35fr_1fr]')}>
          {!scoped && <Panel className="min-w-0">
            <PanelTitle title="近期采集动态" extra={<Link to="/tasks" className="flex items-center gap-1 text-[11px] text-accent">全部任务<ArrowRight size={12} /></Link>} />
            <p className="-mt-1 mb-4 text-xs text-slate-400">最近上报的任务与发现记录，分别显示采集状态和推送进度</p>
            {!data.recentTasks?.length ? <EmptyState title="还没有采集任务" desc="采集节点上报后，任务状态会出现在这里。" /> : <div className="space-y-2.5">
              {data.recentTasks.slice(0, 6).map((task) => {
                const presentation = taskPresentation(task);
                return <Link key={task.id} to="/tasks" className="flex items-center gap-3 rounded-xl border border-slate-200/70 p-3.5 hover:border-blue-200 hover:bg-slate-50/50">
                <span className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg bg-slate-50 text-slate-400"><Database size={16} /></span>
                <div className="min-w-0 flex-1"><div className="truncate text-xs font-medium text-slate-800" title={task.name || task.targets}>{task.name || task.targets || `任务 #${task.id}`}</div><div className="mt-1 text-[10px] text-slate-400">{fmtTime(task.updated_at)} · {task.source || '未知来源'}</div><div className="mt-2 inline-block rounded-full bg-blue-50 px-2 py-0.5 text-[10px] text-accent">发现 {number(task.found)} 条</div>{presentation.delivery && <div className="mt-1 text-[10px] text-slate-500">{presentation.delivery}</div>}{presentation.issue && <div className="mt-1 text-[10px] text-amber-700">{presentation.issue}</div>}</div>
                <span title={presentation.reason} className={cls('shrink-0 rounded-full px-2 py-1 text-[10px]', presentation.tone === 'error' ? 'bg-rose-50 text-rose-600' : presentation.tone === 'running' ? 'bg-blue-50 text-accent' : presentation.tone === 'waiting' ? 'bg-amber-50 text-amber-700' : 'bg-emerald-50 text-emerald-700')}>{presentation.label}</span><ArrowRight size={13} className="shrink-0 text-slate-300" />
              </Link>})}
            </div>}
          </Panel>}
          <div className="space-y-5">
            <Panel><PanelTitle title="风险分布" extra={<span className="text-[10px] text-slate-400">当前可见资产</span>} />
              <div className="mb-4 flex h-2 overflow-hidden rounded-full bg-slate-100">{risks.map((item) => <span key={item.risk} style={{ width: `${data.total ? item.count / data.total * 100 : 0}%`, backgroundColor: riskColors[item.risk] }} />)}</div>
              <div className="space-y-2.5">{risks.map((item) => <Link key={item.risk} to={`/assets?q=risk%3A${item.risk}`} className="flex items-center justify-between rounded-lg px-1 py-1 text-xs hover:bg-slate-50"><span className="flex items-center gap-2 text-slate-600"><span className="h-2 w-2 rounded-full" style={{ backgroundColor: riskColors[item.risk] }} />{RISK_LABEL[item.risk]}</span><span className="tabular-nums text-slate-700">{number(item.count)}<span className="ml-3 inline-block w-11 text-right text-[10px] text-slate-400">{data.total ? (item.count / data.total * 100).toFixed(1) : '0.0'}%</span></span></Link>)}</div>
            </Panel>
            <Panel><PanelTitle title="统计口径" /><div className="space-y-3 text-xs leading-5 text-slate-500"><p><b className="font-medium text-slate-700">资产总量：</b>统计资产记录，同一域名的不同协议、端口可能分别入库。</p><p><b className="font-medium text-slate-700">资产库：</b>按子域聚合展示，因此列表行数与资产记录总数不同。</p><p><b className="font-medium text-slate-700">趋势：</b>按首次入库日期统计新增，缺少记录的日期保留为空。</p>{scoped && <p>所有数字只包含你已选择的 SRC 范围。</p>}</div></Panel>
          </div>
          <Panel><PanelTitle title={scoped ? '我的 SRC 资产' : '厂商资产分布'} extra={<Link to="/vendors" className="text-[11px] text-accent">查看目录<ArrowRight size={11} className="ml-1 inline" /></Link>} />
            {!data.topVendors?.length ? <EmptyState title="暂无厂商资产" desc="厂商范围绑定并入库后会显示在这里。" /> : <div className="space-y-3">{data.topVendors.map((vendor, i) => <Link key={vendor.id} to={`/assets?vendor_id=${vendor.id}`} onClick={() => user && rememberVendor(user.id, { id: vendor.id, name: vendor.name })} className="flex items-center gap-3 text-xs"><span className="flex h-6 w-6 shrink-0 items-center justify-center rounded-lg bg-slate-50 text-[10px] text-slate-400">{i + 1}</span><div className="min-w-0 flex-1"><div className="mb-1.5 flex justify-between gap-2"><span className="truncate text-slate-600">{vendor.name}</span><span className="shrink-0 tabular-nums text-slate-700">{number(vendor.assets)}</span></div><div className="h-1 overflow-hidden rounded-full bg-slate-100"><div className="h-full rounded-full bg-blue-200" style={{ width: `${Math.max(2, vendor.assets / Math.max(1, data.topVendors[0].assets) * 100)}%` }} /></div></div><ArrowRight size={12} className="text-slate-300" /></Link>)}</div>}
          </Panel>
          <Panel><PanelTitle title="资产类型" extra={<Link to="/assets" className="text-[11px] text-accent">资产检索</Link>} />{!types.length ? <EmptyState title="暂无资产类型统计" /> : <div className="space-y-3">{types.slice(0, 8).map((item) => <Link key={item.type} to={`/assets?q=${encodeURIComponent(`type:${item.type}`)}`} className="flex justify-between text-xs hover:text-accent"><span className="text-slate-500">{TYPE_LABEL[item.type] || item.type}</span><span className="tabular-nums text-slate-700">{number(item.c)}</span></Link>)}</div>}{!scoped && Boolean(data.sources?.length) && <div className="mt-5 border-t border-slate-100 pt-4"><div className="mb-3 text-xs font-medium text-slate-700">数据来源</div><div className="flex flex-wrap gap-2">{data.sources.slice(0, 8).map((item) => <Link key={item.source} to={`/assets?source=${encodeURIComponent(item.source)}`} className="rounded-lg border border-slate-200/70 px-2 py-1.5 text-[10px] text-slate-500">{item.source || 'unknown'} <span className="ml-1 tabular-nums text-slate-700">{number(item.c)}</span></Link>)}</div></div>}</Panel>
        </div>
      </>}
    </div>
  );
}
