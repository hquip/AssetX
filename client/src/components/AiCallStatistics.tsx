import { useEffect, useState } from 'react';
import { api, errorMessage, isAbortError, qs } from '../api';
import { cls } from '../lib';
import type { AiCallUsage } from '../types';
import { Pager } from './Pager';
import { Btn, EmptyState, ErrorBanner, Field } from './ui';

const groups = {all: '全部', admin: '管理员', user: '用户'} as const;
const presets = {all: '全部时间', today: '今天', yesterday: '昨天', '24h': '近 24 小时',
  '7d': '近 7 天', '14d': '近 14 天', '30d': '近 30 天', month: '本月', last_month: '上月'} as const;
type Preset = keyof typeof presets;
const beijingTime = (value: string) => new Date(value).toLocaleString('zh-CN', {
  timeZone: 'Asia/Shanghai', year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', hour12: false,
});
export default function AiCallStatistics({isAdmin}: {isAdmin: boolean}) {
  const [data,setData] = useState<AiCallUsage | null>(null);
  const [scope,setScope] = useState<'all' | 'admin' | 'user'>('all');
  const [preset,setPreset] = useState<Preset>('all');
  const [input,setInput] = useState('');
  const [q,setQ] = useState('');
  const [page,setPage] = useState(1);
  const [size,setSize] = useState(25);
  const [refresh,setRefresh] = useState(0);
  const [error,setError] = useState('');
  const [loading,setLoading] = useState(false);
  useEffect(() => {
    const timer=window.setTimeout(() => {setQ(input.trim());setPage(1);},300);
    return () => window.clearTimeout(timer);
  },[input]);
  useEffect(() => {
    const timer=window.setInterval(() => {if (!document.hidden) setRefresh(n => n+1);},20_000);
    return () => window.clearInterval(timer);
  },[]);
  useEffect(() => {
    const controller=new AbortController();
    setLoading(true);setError('');setData(null);
    const path=isAdmin ? '/api/ai/usage' : '/api/me/ai-usage';
    api<AiCallUsage>(path+qs({scope: isAdmin ? scope : 'all',q: isAdmin ? q : '',page,size,preset}),{signal: controller.signal})
      .then(result => {if (!controller.signal.aborted) setData(result);})
      .catch(err => {if (!isAbortError(err)) setError(errorMessage(err,'调用统计加载失败'));})
      .finally(() => {if (!controller.signal.aborted) setLoading(false);});
    return () => controller.abort();
  },[isAdmin,scope,q,page,size,refresh,preset]);
  const visibleGroups: Array<'all' | 'admin' | 'user'>=isAdmin ? ['all','admin','user'] : ['all'];
  return (
    <section className="space-y-3">
      <div className="flex items-center justify-between gap-3">
        <div className="text-sm font-medium text-slate-800">API / MCP 调用统计</div>
        <Btn type="button" disabled={loading} onClick={() => setRefresh(n => n+1)}>{loading ? '更新中…' : '刷新统计'}</Btn>
      </div>
      <div role="group" aria-label="调用统计时间范围" className="flex flex-wrap gap-2">
        {(Object.entries(presets) as Array<[Preset,string]>).map(([key,label]) => <button key={key} type="button"
          aria-pressed={preset===key} onClick={() => {setPreset(key);setPage(1);}}
          className={cls('rounded-md border px-3 py-1.5 text-xs',preset===key ? 'border-blue-300 bg-blue-50 text-blue-700' : 'border-slate-200 text-slate-600 hover:bg-slate-50')}>{label}</button>)}
      </div>
      <ErrorBanner message={error} />
      <p className="text-xs leading-5 text-slate-500" aria-live="polite">
        {presets[preset]} · 北京时间。{preset==='24h' ? '滚动统计，按分钟汇总，起点取整到分钟。' : preset==='7d' || preset==='14d' || preset==='30d' ? '包含今天，按自然日统计。' : '按自然日统计。'}
        {data?.range.start && <> 起始：{beijingTime(data.range.start)}。</>}
      </p>
      {data?.range.partial && <p role="status" className="rounded-md bg-amber-50 px-3 py-2 text-xs leading-5 text-amber-800">
        {preset==='24h' ? '历史数据仅有每日汇总，无法还原完整的近 24 小时。' : '该时间范围内，启用统计之前的数据未记录。'}
        当前仅显示 {data.range.available_since ? beijingTime(data.range.available_since) : '启用统计时'} 以来已记录的调用。
      </p>}
      <div className={cls('grid gap-3',isAdmin ? 'sm:grid-cols-3' : 'grid-cols-1')}>
        {visibleGroups.map(key => {
          const count=data?.groups[key];
          return (
            <button key={key} type="button" onClick={() => {setScope(key);setPage(1);}}
              aria-pressed={scope===key}
              className={cls('rounded-xl border p-3 text-left',scope===key ? 'border-blue-300 bg-blue-50/50' : 'border-slate-200 bg-slate-50')}>
              <div className="mb-2 text-xs font-medium text-slate-600">{isAdmin ? groups[key] : '我的调用'} · {presets[preset]}</div>
              <div className="grid grid-cols-2 gap-3">
                <div><div className="text-[11px] text-slate-500">API 调用</div><div className="text-xl font-semibold tabular-nums text-slate-900">{count?.api_calls.toLocaleString() ?? '—'}</div></div>
                <div><div className="text-[11px] text-slate-500">MCP 调用</div><div className="text-xl font-semibold tabular-nums text-slate-900">{count?.mcp_calls.toLocaleString() ?? '—'}</div></div>
              </div>
              <div className="mt-2 text-[11px] text-slate-400">失败：API {count?.api_failed ?? '—'} / MCP {count?.mcp_failed ?? '—'}</div>
            </button>
          );
        })}
      </div>
      <p className="text-[11px] leading-5 text-slate-500">
        从 {data?.started_at ? beijingTime(data.started_at) : '功能启用时'} 开始统计。卡片和账号明细均使用所选时间范围；账号类型和用户名只筛选明细。
        每次通过 Token 鉴权的接口请求计一次，失败调用计入总数。
        MCP 只统计工具调用，握手、保活和工具列表不计；内部转发不重复累计。用户范围为非管理员账号。
      </p>
      {isAdmin && <>
        <div className="flex flex-wrap items-center gap-2"><span className="text-xs text-slate-500">{groups[scope]}账号明细 · {presets[preset]}</span><Field aria-label="按用户名筛选调用统计" placeholder="搜索用户名" value={input} onChange={e => setInput(e.target.value)} /></div>
        {data && data.users.length===0 ? <EmptyState title="该范围暂无调用" /> : data && <div className="overflow-x-auto rounded-md border border-slate-200">
          <table className="w-full min-w-[650px] text-xs text-left">
            <thead className="bg-slate-50 text-slate-500"><tr><th className="px-3 py-2">用户</th><th>API 调用</th><th>MCP 调用</th><th>失败 API / MCP</th><th className="px-3">范围内最近调用（北京）</th></tr></thead>
            <tbody>{data.users.map(row => <tr key={row.user_id} className="border-t border-slate-100"><td className="px-3 py-2">{row.username}<span className="ml-2 text-slate-400">{row.role==='admin' ? '管理员' : '用户'}</span></td><td className="tabular-nums">{row.api_calls.toLocaleString()}</td><td className="tabular-nums">{row.mcp_calls.toLocaleString()}</td><td>{row.api_failed} / {row.mcp_failed}</td><td className="px-3 text-slate-400">{row.last_called_at ? beijingTime(row.last_called_at) : '—'}</td></tr>)}</tbody>
          </table>
        </div>}
        <Pager page={page} size={size} total={data?.total || 0} disabled={loading} onPage={setPage} onSize={n => {setSize(n);setPage(1);}} />
      </>}
    </section>
  );
}
