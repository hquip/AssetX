import {useEffect,useRef,useState} from 'react';
import {api,errorMessage,isAbortError} from '../api';
import {fmtTime} from '../lib';
import {Btn,ErrorBanner,Field,Panel} from './ui';
const labels:Record<string,string>={running:'正在检测',completed:'本轮完成',partial:'本轮部分完成',waiting_daily_quota:'额度已用完，次日续查',needs_attention:'需要检查',interrupted:'等待续查',disabled:'监控已关闭',waiting_selection:'等待勾选项目'};
type Project={id:number;name:string};
type Settings={enabled:boolean;selected_vendor_ids:number[]};
export default function MobileWatchStatus(){
 const [watch,setWatch]=useState<Record<string,any>|null>(null),[error,setError]=useState('');
 const [enabled,setEnabled]=useState(false),[selected,setSelected]=useState<number[]>([]),[projects,setProjects]=useState<Project[]>([]),[query,setQuery]=useState(''),[saving,setSaving]=useState(false),[saved,setSaved]=useState(false);
 const dirty=useRef(false),action=useRef<AbortController|null>(null);
 useEffect(()=>{
  let controller:AbortController|undefined;
  const load=()=>{controller?.abort();controller=new AbortController();void api<{watch:Record<string,any>|null;settings:Settings;projects:Project[]}>('/api/mobile-assets/watch',{signal:controller.signal}).then(data=>{
   setWatch(data.watch);setProjects(data.projects);if(!dirty.current){setEnabled(data.settings.enabled);setSelected(data.settings.selected_vendor_ids);}setError('');
  }).catch(e=>{if(!isAbortError(e))setError(errorMessage(e,'监控设置加载失败'));});};
  load();const timer=window.setInterval(()=>{if(!document.hidden)load();},30000);
  return()=>{controller?.abort();action.current?.abort();window.clearInterval(timer);};
 },[]);
 const changed=()=>{dirty.current=true;setSaved(false);};
 const toggle=(id:number)=>{changed();setSelected(ids=>ids.includes(id)?ids.filter(value=>value!==id):[...ids,id]);};
 const save=async()=>{
  if(enabled && !selected.length){setError('请至少勾选一个 SRC 项目');return;}
  const controller=new AbortController();action.current?.abort();action.current=controller;setSaving(true);setError('');
  try{
   const data=await api<{settings:Settings}>('/api/mobile-assets/watch/settings',{method:'PUT',body:JSON.stringify({enabled,selected_vendor_ids:selected}),signal:controller.signal});
   dirty.current=false;setEnabled(data.settings.enabled);setSelected(data.settings.selected_vendor_ids);setWatch(current=>({...current,enabled:data.settings.enabled}));setSaved(true);
  }catch(e){if(!isAbortError(e))setError(errorMessage(e,'监控设置保存失败'));}finally{if(!controller.signal.aborted)setSaving(false);}
 };
 const visible=projects.filter(p=>p.name.toLowerCase().includes(query.trim().toLowerCase()));
 const monitoring=Boolean(watch?.enabled);
 return <Panel className="space-y-3">
  <div className="flex flex-wrap items-center justify-between gap-2"><b className="text-sm text-slate-800">移动资产每日监控</b><span className="text-xs text-slate-500">{!monitoring?'监控已关闭':watch?.status==='disabled'?'等待每日检测':labels[watch?.status]||'等待每日检测'}</span></div>
  <ErrorBanner message={error}/>
  <label className="flex items-center gap-2 text-sm text-slate-700"><input type="checkbox" checked={enabled} disabled={saving} onChange={e=>{changed();setEnabled(e.target.checked);}}/>启用每日监控</label>
  <div className="flex flex-wrap items-center gap-2"><Field aria-label="搜索监控项目" placeholder="搜索 SRC 项目" value={query} onChange={e=>setQuery(e.target.value)}/><Btn type="button" disabled={saving} onClick={()=>{changed();setSelected(ids=>[...new Set([...ids,...visible.map(p=>p.id)])]);}}>勾选当前列表</Btn><Btn type="button" disabled={saving} onClick={()=>{changed();setSelected([]);}}>取消全部</Btn><span className="text-xs text-slate-500">已勾选 {selected.length} 个项目</span></div>
  <div className="grid max-h-56 grid-cols-1 gap-2 overflow-auto rounded-xl border border-slate-200 p-3 sm:grid-cols-2 lg:grid-cols-3">
   {visible.map(project=><label key={project.id} className="flex min-w-0 items-center gap-2 text-xs text-slate-600"><input type="checkbox" aria-label={'监控 '+project.name} disabled={saving} checked={selected.includes(project.id)} onChange={()=>toggle(project.id)}/><span className="truncate" title={project.name}>{project.name}</span></label>)}
   {!visible.length&&<span className="text-xs text-slate-400">没有匹配的项目</span>}
  </div>
  <div className="flex flex-wrap items-center gap-3"><Btn type="button" variant="primary" disabled={saving} onClick={()=>void save()}>{saving?'保存中…':'保存监控设置'}</Btn>{saved&&<span className="text-xs text-emerald-700">已保存</span>}<span className="text-xs text-slate-500">保存后每天 08:10（北京时间）检测勾选项目；新增项目默认不勾选。</span></div>
  {watch&&<><div className="flex flex-wrap gap-x-6 gap-y-2 text-xs text-slate-600"><span>今日预算占用 {watch.daily_used||0} / {watch.daily_budget||250}</span><span>最近一轮 {watch.completed_groups||0} / {watch.total_groups||0} 个查询组</span><span>本轮新增 {watch.inserted||0} 条</span><span>跳过已有 {watch.known_skipped||0} 条</span></div>
  <p className="text-[11px] leading-5 text-slate-500">多家公司合并查询，三类移动资产一起返回，仅新增记录入库。提供方暂不支持时间增量筛选，结果可能含旧资产；程序不逐条查询已有资产。达到预算后保留分页，次日续查。关闭后停止后续查询，正在进行的请求可能已经计费。</p>
  {monitoring&&watch.last_error&&<p className="text-xs text-amber-700">{watch.last_error}</p>}
  {monitoring&&watch.pending_company_projects?.length>0&&<p className="text-xs text-amber-700">有 {watch.pending_company_projects.length} 个项目的主体待识别或核实，尚未计为监控完成。</p>}
  <p className="text-[11px] text-slate-400">最近完成：{fmtTime(watch.last_completed_at)} · 最近更新：{fmtTime(watch.updated_at)}</p></>}
 </Panel>;
}
