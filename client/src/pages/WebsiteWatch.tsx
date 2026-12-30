import { useEffect,useState } from 'react';
import { Activity,ChevronLeft,ChevronRight,RefreshCw } from 'lucide-react';
import { api,errorMessage,isAbortError,qs } from '../api';
import { useAuth } from '../auth';
import { fmtTime } from '../lib';
import { Btn,EmptyState,ErrorBanner,Field,LoadingBlock,PageHeader,Panel,Select } from '../components/ui';

type Settings={enabled:boolean;interval_minutes:number;concurrency:number;mode:'all'|'selected';vendor_ids:number[];worker_heartbeat?:string;discovery_completed_at?:string;last_error?:string};
type Difference={field:string;before:unknown;after:unknown};
type Result={settings:Settings|null;items:any[];vendors:Array<{id:number;name:string}>;has_more:boolean};
type Stats={counts:Record<string,number>;counts_updated_at:string};
const names:Record<string,string>={status_code:'状态码',title:'标题',server:'服务器标识',redirect:'跳转地址',content_type:'响应类型',fingerprints:'服务特征',scripts:'JS 引用列表',content_hash:'正文内容',availability:'可访问状态'};
const availability:Record<string,string>={reachable:'可访问',unreachable:'连续访问失败',unknown:'尚未建立基线'};
function valueText(value:unknown){return value==null?'—':Array.isArray(value)?value.join('\n'):typeof value==='object'?JSON.stringify(value):availability[String(value)]||String(value);}

export default function WebsiteWatch(){
  const {user}=useAuth(),admin=user?.role==='admin';
  const [data,setData]=useState<Result|null>(null),[form,setForm]=useState<Settings|null>(null),[dataKey,setDataKey]=useState('');
  const [stats,setStats]=useState<Stats|null>(null),[statsKey,setStatsKey]=useState(''),[statsError,setStatsError]=useState('');
  const [tab,setTab]=useState('changes'),[vendor,setVendor]=useState(''),[query,setQuery]=useState(''),[page,setPage]=useState(1),[version,setVersion]=useState(0);
  const [error,setError]=useState(''),[busy,setBusy]=useState(true),[saving,setSaving]=useState(false),[saved,setSaved]=useState('');
  const listKey=JSON.stringify([tab,vendor,query,page]),filterKey=JSON.stringify([vendor,query]);
  useEffect(()=>{
    let disposed=false,timer:ReturnType<typeof setTimeout>,active:AbortController|undefined;
    const load=async(initial=false)=>{
      if(disposed)return;
      const controller=new AbortController();active=controller;let timedOut=false;
      const deadline=setTimeout(()=>{timedOut=true;controller.abort();},20000);
      if(initial)setBusy(true);
      try{const result=await api<Result>('/api/website-watch'+qs({tab,vendor_id:vendor,q:query,page,size:30,include_counts:0}),{signal:controller.signal});
        if(!disposed&&!controller.signal.aborted){setData(result);setDataKey(listKey);setError('');if(result.settings)setForm(previous=>previous||result.settings);}
      }catch(e){if(!disposed&&(timedOut||!isAbortError(e)))setError(timedOut?'列表加载超时，请点击刷新重试。':errorMessage(e));}
      finally{clearTimeout(deadline);if(!disposed){setBusy(false);schedule();}}
    };
    // Schedule only after completion: polling never aborts an in-flight request.
    const schedule=()=>{timer=setTimeout(()=>{if(document.visibilityState==='visible')void load();else schedule();},30000);};
    void load(true);
    return()=>{disposed=true;clearTimeout(timer);active?.abort();};
  },[listKey,version]);
  useEffect(()=>{
    let disposed=false,timer:ReturnType<typeof setTimeout>,active:AbortController|undefined;
    const schedule=()=>{timer=setTimeout(()=>{if(document.visibilityState==='visible')void load();else schedule();},30000);};
    const load=async()=>{
      const controller=new AbortController();active=controller;let timedOut=false;
      const deadline=setTimeout(()=>{timedOut=true;controller.abort();},20000);
      try{
        const result=await api<Stats>('/api/website-watch/stats'+qs({vendor_id:vendor,q:query}),{signal:controller.signal});
        if(!disposed&&!controller.signal.aborted){setStats(result);setStatsKey(filterKey);setStatsError('');}
      }catch(e){if(!disposed&&(timedOut||!isAbortError(e)))setStatsError(timedOut?'统计加载超时，稍后自动重试。':errorMessage(e));}
      finally{clearTimeout(deadline);if(!disposed)schedule();}
    };
    setStatsError('');void load();
    return()=>{disposed=true;clearTimeout(timer);active?.abort();};
  },[filterKey,version]);
  const save=async()=>{
    if(!form)return;setSaving(true);setError('');setSaved('');
    try{const {enabled,interval_minutes,concurrency,mode,vendor_ids}=form;
      const result=await api<{settings:Settings}>('/api/website-watch/settings',{method:'PUT',body:JSON.stringify({enabled,interval_minutes,concurrency,mode,vendor_ids})});
      setForm(result.settings);setVersion(v=>v+1);setSaved(enabled?'监控已开启，后台按队列持续检查。':'监控已暂停。');
    }catch(e){setError(errorMessage(e));}finally{setSaving(false);}
  };
  const changeTab=(next:string)=>{setTab(next);setPage(1);};
  const counts=statsKey===filterKey?stats?.counts:null,heartbeat=data?.settings?.worker_heartbeat;
  const running=data?.settings?.enabled && heartbeat && Date.now()-Date.parse(heartbeat)<120000;
  return <div className="min-w-0 space-y-5 [&_select]:max-w-full [&_input]:max-w-full">
    <PageHeader title="网站变化监控" desc="按站点首页持续回访，保存变化前后值和发现时间" actions={<Btn onClick={()=>setVersion(v=>v+1)}><RefreshCw size={14}/>刷新</Btn>}/>
    <ErrorBanner message={error}/>
    <ErrorBanner message={statsError}/>
    {admin&&form&&<Panel className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3"><div className="flex items-center gap-2 text-sm font-medium"><Activity size={16}/>{data?.settings?.enabled?(running?'监控运行中':'监控已开启 · 等待后台回应'):'监控已暂停'}</div><span className="text-xs text-slate-500">最近后台检查：{fmtTime(heartbeat)}</span></div>
      <div className="flex flex-wrap items-center gap-3">
        <label className="flex items-center gap-2 text-sm"><input type="checkbox" checked={form.enabled} onChange={e=>setForm({...form,enabled:e.target.checked})}/>启用网站监控</label>
        <Select aria-label="监控范围" value={form.mode} onChange={e=>setForm({...form,mode:e.target.value as Settings['mode']})}><option value="all">全部已有网站</option><option value="selected">仅选择的项目</option></Select>
        <label className="flex items-center gap-2 text-xs text-slate-500">检查间隔<Select aria-label="检查间隔" value={form.interval_minutes} onChange={e=>setForm({...form,interval_minutes:Number(e.target.value)})}><option value={60}>每小时</option><option value={360}>每 6 小时</option><option value={1440}>每天</option><option value={10080}>每周</option></Select></label>
        <label className="flex items-center gap-2 text-xs text-slate-500">并发<Field aria-label="监控并发" className="w-20" type="number" min={1} max={40} value={form.concurrency} onChange={e=>setForm({...form,concurrency:Number(e.target.value)})}/></label>
        <Btn variant="primary" disabled={saving} onClick={()=>void save()}>保存配置</Btn>{saved&&<span role="status" className="text-xs text-emerald-700">{saved}</span>}
      </div>
      {form.mode==='selected'&&<div className="flex max-h-44 flex-wrap gap-3 overflow-auto rounded-xl border border-slate-200 p-3">{data?.vendors.map(item=><label key={item.id} className="flex items-center gap-1 text-xs"><input type="checkbox" checked={form.vendor_ids.includes(item.id)} onChange={e=>setForm({...form,vendor_ids:e.target.checked?[...form.vendor_ids,item.id]:form.vendor_ids.filter(id=>id!==item.id)})}/>{item.name}</label>)}</div>}
      <p className="text-xs leading-6 text-slate-500">相同项目内按协议、主机、端口去重，每个站点检查首页。首次成功访问建立基线，后续记录标题、状态码、跳转、服务特征、正文及 JS 引用列表的变化。访问连续失败 3 次后记录异常；常见时间戳和请求标识会做归一化处理。</p>
      <p className="text-xs leading-5 text-slate-400">检查间隔按每个站点上次检查时间计算；大批量首次登记和基线会逐步完成。正文最多采样 2 MiB，超出时仅比较状态码等响应信息；JS 引用列表变化不代表脚本内容已变化。</p>
    </Panel>}
    <div className="grid grid-cols-2 gap-3 lg:grid-cols-5">{[['已登记站点',counts?.total],['已检查',counts?.checked],['已建立基线',counts?.baselined],['待检查',counts?.due],['连续访问失败',counts?.unreachable]].map(([label,value])=><Panel key={String(label)}><div className="text-xs text-slate-500">{label}</div><div className="mt-2 text-xl font-semibold tabular-nums">{value==null?'…':Number(value).toLocaleString()}</div></Panel>)}</div>
    <p className="text-xs text-slate-400">{counts?`统计更新于 ${fmtTime(stats?.counts_updated_at)}，后台定期刷新。`:'统计加载中，列表和监控配置可独立查看。'}</p>
    {admin&&!data?.settings?.discovery_completed_at&&data?.settings?.enabled&&<p className="text-xs text-slate-500">正在从资产库逐批登记网站，站点总数和基线数会随后台进度更新。</p>}
    <Panel className="min-w-0 space-y-3"><div className="flex min-w-0 flex-wrap items-center gap-2"><Btn variant={tab==='changes'?'primary':'ghost'} onClick={()=>changeTab('changes')}>变化记录</Btn><Btn variant={tab==='sites'?'primary':'ghost'} onClick={()=>changeTab('sites')}>监控站点</Btn><Select className="min-w-0 max-w-full sm:max-w-xs" aria-label="筛选项目" value={vendor} onChange={e=>{setVendor(e.target.value);setPage(1);}}><option value="">全部可见项目</option>{data?.vendors.map(item=><option key={item.id} value={item.id}>{item.name}</option>)}</Select><Field aria-label="筛选网站" placeholder="输入域名后按回车" onKeyDown={e=>{if(e.key==='Enter'){setQuery(e.currentTarget.value.trim());setPage(1);}}}/></div>
      {(!data||dataKey!==listKey)?(busy?<LoadingBlock/>:<EmptyState title="列表暂时无法加载" desc="请点击刷新重试。"/>):!data.items.length?<EmptyState title={tab==='changes'?'暂无已确认的网站变化':'网站正在逐步登记'} desc={tab==='changes'?'基线建立后，后续检查到的变化会显示在这里。':'后台自动从现有网站资产中提取首页，无需重复采集。'}/>:<div className="space-y-3">{data.items.map(row=><div key={row.id||row.site_key} className="rounded-xl border border-slate-200 p-4"><div className="flex flex-wrap justify-between gap-2"><a href={row.origin} target="_blank" rel="noreferrer" className="break-all text-sm font-medium text-accent">{row.origin}</a><span className="text-xs text-slate-500">{row.vendor_name||'未归属项目'} · {fmtTime(row.detected_at||row.last_checked_at)}</span></div>
        {tab==='changes'?<div className="mt-3 space-y-2">{((row.changes||[]) as Difference[]).map(diff=><details key={diff.field} className="rounded-lg bg-slate-50 p-2 text-xs"><summary className="cursor-pointer font-medium text-slate-700">{names[diff.field]||diff.field}发生变化</summary><div className="mt-3 grid gap-2 sm:grid-cols-2"><div><div className="mb-1 text-slate-400">变化前</div><pre className="max-h-48 overflow-auto whitespace-pre-wrap break-all text-slate-600">{valueText(diff.before)}</pre></div><div><div className="mb-1 text-slate-400">变化后</div><pre className="max-h-48 overflow-auto whitespace-pre-wrap break-all text-slate-800">{valueText(diff.after)}</pre></div></div></details>)}</div>:<div className="mt-3 flex flex-wrap gap-x-5 gap-y-1 text-xs text-slate-500"><span>{row.last_error==='target_not_public'?'已过滤非公网地址':availability[row.availability]||row.availability}</span><span>基线：{fmtTime(row.baseline_at)}</span>{row.snapshot&&<><span>HTTP {row.snapshot.status_code}</span><span className="max-w-full break-all">{row.snapshot.title||'无标题'}</span></>}{row.last_error&&row.last_error!=='target_not_public'&&<span>最近请求：{row.last_error}</span>}<span>下次：{fmtTime(new Date(Number(row.next_check_at)).toISOString())}</span></div>}
      </div>)}</div>}
      <div className="flex items-center justify-between border-t border-slate-100 pt-3 text-xs text-slate-500"><span>第 {page} 页 · 每页 30 条</span><div className="flex gap-2"><Btn disabled={page===1||busy} onClick={()=>setPage(v=>v-1)}><ChevronLeft size={14}/>上一页</Btn><Btn disabled={!data?.has_more||busy} onClick={()=>setPage(v=>v+1)}>下一页<ChevronRight size={14}/></Btn></div></div>
    </Panel>
  </div>;
}
