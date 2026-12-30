import { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { ChevronLeft, ChevronRight, Download, RefreshCw, Smartphone, X } from 'lucide-react';
import { api, errorMessage, isAbortError, qs } from '../api';
import { useAuth } from '../auth';
import { TYPE_LABEL, cls, fmtTime } from '../lib';
import { Btn, EmptyState, ErrorBanner, Field, LoadingBlock, PageHeader, Panel, Select } from '../components/ui';
import type { Asset } from '../types';
import MobileWatchStatus from '../components/MobileWatchStatus';

type MobileRow=Asset & {ownership_status:string};
type Page={total:number;page:number;size:number;counts:Record<string,number>;items:MobileRow[]};
const ownershipLabel:Record<string,string>={matched:'SRC 主体匹配',pending:'待核实',confirmed:'人工核实',rejected:'已排除'};
const basisLabel:Record<string,string>={provider_company_exact:'提供方公司全名与主体清单完全匹配',company_not_in_declared_scope:'提供方公司不在本次主体清单中',provider_company_missing:'提供方没有明确公司主体',no_declared_company:'关键词发现，未指定公司主体',exact_domain_company_record:'根域名/WWW 域名公司记录'};
function object(value:unknown):Record<string,any>{if(typeof value==='string'){try{return object(JSON.parse(value));}catch{return {};}}return value && typeof value==='object' && !Array.isArray(value)?value as Record<string,any>:{};}
function metadata(row:MobileRow){const raw=object(row.raw);return {...object(raw.raw),...raw,...object(row.extra)};}
const text=(value:unknown)=>value==null || value===''?'—':typeof value==='object'?JSON.stringify(value):String(value);

export default function MobileAssets(){
  const {user}=useAuth();
  const [type,setType]=useState('all'),[ownership,setOwnership]=useState('verified'),[vendor,setVendor]=useState(''),[query,setQuery]=useState(''),[page,setPage]=useState(1),[version,setVersion]=useState(0);
  const [newSince,setNewSince]=useState('all');
  const [result,setResult]=useState<Page|null>(null),[vendors,setVendors]=useState<Array<{id:number;name:string}>>([]),[loading,setLoading]=useState(true),[error,setError]=useState('');
  const [detail,setDetail]=useState<MobileRow|null>(null),[note,setNote]=useState(''),[evidence,setEvidence]=useState(''),[saving,setSaving]=useState(false),[reviewError,setReviewError]=useState('');
  const canReview=user?.role==='admin'||user?.role==='operator';
  useEffect(()=>{const controller=new AbortController();
    api<any>('/api/vendors'+qs({page:1,size:200}),{signal:controller.signal}).then(data=>setVendors(Array.isArray(data)?data:data.items||[])).catch(e=>{if(!isAbortError(e))setError(errorMessage(e));});
    return()=>controller.abort();
  },[]);
  useEffect(()=>{const controller=new AbortController();setLoading(true);setError('');
    api<Page>('/api/mobile-assets'+qs({type,ownership,vendor_id:vendor||undefined,q:query,page,size:30,new_since:newSince}),{signal:controller.signal})
      .then(data=>{if(!controller.signal.aborted)setResult(data);}).catch(e=>{if(!isAbortError(e))setError(errorMessage(e));})
      .finally(()=>{if(!controller.signal.aborted)setLoading(false);});return()=>controller.abort();
  },[type,ownership,vendor,query,page,version,newSince]);
  useEffect(()=>{if(!detail)return;const key=(event:KeyboardEvent)=>{if(event.key==='Escape')setDetail(null);};window.addEventListener('keydown',key);return()=>window.removeEventListener('keydown',key);},[detail]);
  const change=(setter:(value:string)=>void,value:string)=>{setter(value);setPage(1);};
  const open=(row:MobileRow)=>{setDetail(row);setNote('');setEvidence('');setReviewError('');};
  const review=async(status:string)=>{
    if(!detail || !note.trim()){setReviewError('请填写核实依据，例如官网主体、备案资料或小程序认证主体');return;}
    setSaving(true);setReviewError('');try{
      const data=await api<any>('/api/mobile-assets/'+detail.id+'/ownership',{method:'PATCH',body:JSON.stringify({status,note:note.trim(),evidence_url:evidence.trim()||undefined})});
      setDetail({...detail,ownership_status:data.ownership_status,extra:{...object(detail.extra),ownership_review:data.review}});setVersion(value=>value+1);
    }catch(e){setReviewError(errorMessage(e));}finally{setSaving(false);}
  };
  const exportPage=()=>{
    const fields=['type','name','vendor','company','appid','original_id','wechat_id','package_name','version','page_path','description','ownership_status','ownership_seed_domain'];
    const escape=(value:unknown)=>'"'+text(value).replace(/^[=+\-@\t\r]/,'\' $&').replaceAll('"','""')+'"';
    const rows=(result?.items||[]).map(row=>{const m=metadata(row);return {type:TYPE_LABEL[row.type]||row.type,name:m.name||row.title,vendor:row.vendor_name,company:row.org,appid:m.appid,original_id:m.original_id,wechat_id:m.wechat_id,package_name:m.package_name,version:m.version,page_path:m.page_path,description:m.description,ownership_status:ownershipLabel[row.ownership_status]||row.ownership_status,ownership_seed_domain:m.ownership_seed_domain};});
    const blob=new Blob(['\ufeff'+[fields.join(','),...rows.map(row=>fields.map(key=>escape((row as any)[key])).join(','))].join('\n')],{type:'text/csv;charset=utf-8'});
    const url=URL.createObjectURL(blob),a=document.createElement('a');a.href=url;a.download='mobile-assets-page-'+page+'.csv';a.click();setTimeout(()=>URL.revokeObjectURL(url),1000);
  };
  const m=detail?metadata(detail):{};
  const pages=Math.max(1,Math.ceil((result?.total||0)/30));
  return <div className="space-y-4">
    <PageHeader title="移动资产" desc="APP、微信小程序、公众号独立管理 · 按公司主体核对归属" actions={<>
      <Link to="/assets" className="rounded-xl border border-slate-200 px-3 py-2 text-sm text-slate-700">网站资产</Link>
      {user?.role==='admin'&&<Link to="/ghost?tab=mobilecollect" className="rounded-xl bg-accent px-3 py-2 text-sm text-white">按项目根域名采集</Link>}
    </>} />
    {user?.role==='admin'&&<MobileWatchStatus/>}
    <Panel className="space-y-4">
      <div className="flex flex-wrap gap-2" role="tablist" aria-label="移动类型">{['all','app','miniapp','wechat'].map(kind=><Btn key={kind} role="tab" aria-selected={type===kind} variant={type===kind?'primary':'ghost'} onClick={()=>change(setType,kind)}>{kind==='all'?'全部':TYPE_LABEL[kind]} {kind==='all'?Object.values(result?.counts||{}).reduce((a,b)=>a+b,0):result?.counts[kind]||0}</Btn>)}</div>
      <div className="grid gap-2 md:grid-cols-4"><Field aria-label="搜索移动资产" placeholder="名称、SRC 厂商、公司、AppID、包名" defaultValue={query} onKeyDown={e=>{if(e.key==='Enter')change(setQuery,e.currentTarget.value.trim());}} />
        <Select aria-label="SRC 厂商" value={vendor} onChange={e=>change(setVendor,e.target.value)}><option value="">全部 SRC 厂商</option>{vendors.map(item=><option key={item.id} value={item.id}>{item.name}</option>)}</Select>
        <Select aria-label="归属状态" value={ownership} onChange={e=>change(setOwnership,e.target.value)}><option value="verified">SRC 主体匹配 / 人工核实</option><option value="pending">待核实</option><option value="rejected">已排除</option><option value="all">全部归属状态</option></Select>
        <div className="flex gap-2"><Btn onClick={()=>setVersion(value=>value+1)}><RefreshCw size={14}/>刷新</Btn><Btn onClick={exportPage} disabled={!result?.items.length}><Download size={14}/>导出本页</Btn></div>
      </div>
      <div className="flex flex-wrap items-center gap-2"><span className="text-xs text-slate-500">首次发现</span><Select aria-label="新增时间" value={newSince} onChange={e=>change(setNewSince,e.target.value)}><option value="all">全部时间</option><option value="today">今日新增</option><option value="week">近 7 天新增</option><option value="watch">监控启用后新增</option></Select></div>
      <p className="text-xs leading-5 text-slate-500">默认展示与所属 SRC 公司主体匹配或已人工核实的资产。自动匹配依据提供方公司全名与该 SRC 的主体清单；详情可查看公司关联依据，或用官网、备案及认证主体人工核实。母公司、子公司和品牌名称分别核对。</p>
    </Panel>
    <ErrorBanner message={error}/>
    <Panel padded={false}>{loading?<LoadingBlock label="正在加载移动资产…"/>:!result?.items.length?<EmptyState title="当前条件下没有移动资产" desc="先按项目根域名采集，或切换至待核实查看候选记录。"/>:<div className="overflow-x-auto"><table className="w-full min-w-[1000px] text-left text-xs"><thead className="bg-slate-50 text-slate-500"><tr>{['类型','名称','SRC 厂商','提供方公司主体','AppID / 微信号 / 包名','归属','最近采集'].map(value=><th className="p-3 font-medium" key={value}>{value}</th>)}</tr></thead><tbody>{result.items.map(row=>{const info=metadata(row);return <tr className="cursor-pointer border-t border-slate-100 hover:bg-blue-50/50" key={row.id} onClick={()=>open(row)}><td className="p-3 whitespace-nowrap">{TYPE_LABEL[row.type]||row.type}</td><td className="max-w-[230px] p-3 font-medium text-slate-900">{text(info.name||row.title)}</td><td className="p-3">{text(row.vendor_name)}</td><td className="max-w-[230px] p-3">{text(row.org)}</td><td className="p-3 font-mono break-all">{text(info.appid||info.wechat_id||info.package_name||info.wechat_fakeid)}</td><td className="p-3 whitespace-nowrap"><span className={cls('rounded px-2 py-1',row.ownership_status==='pending'?'bg-amber-50 text-amber-700':row.ownership_status==='rejected'?'bg-slate-100 text-slate-500':'bg-emerald-50 text-emerald-700')}>{ownershipLabel[row.ownership_status]||'待核实'}</span></td><td className="p-3 whitespace-nowrap text-slate-500">{fmtTime(row.last_seen)}</td></tr>;})}</tbody></table></div>}
      <div className="flex items-center justify-between border-t border-slate-100 px-4 py-3 text-xs text-slate-500"><span>共 {result?.total||0} 条 · {page} / {pages} 页</span><div className="flex gap-2"><Btn disabled={page<=1||loading} onClick={()=>setPage(value=>value-1)}><ChevronLeft size={14}/>上一页</Btn><Btn disabled={page>=pages||loading} onClick={()=>setPage(value=>value+1)}>下一页<ChevronRight size={14}/></Btn></div></div>
    </Panel>
    {detail&&<div className="fixed inset-0 z-50 flex justify-end bg-slate-900/25" onClick={()=>setDetail(null)}><aside role="dialog" aria-modal="true" aria-label="移动资产详情" className="h-full w-full max-w-xl overflow-auto bg-white p-6 shadow-xl" onClick={event=>event.stopPropagation()}><div className="mb-6 flex items-center justify-between"><h3 className="flex items-center gap-2 font-semibold"><Smartphone size={18}/>{text(m.name||detail.title)}</h3><Btn aria-label="关闭详情" onClick={()=>setDetail(null)}><X size={18}/></Btn></div>
      <dl className="space-y-3 text-sm">{Object.entries({类型:TYPE_LABEL[detail.type],所属SRC:detail.vendor_name,公司主体:detail.org,首次发现:fmtTime(detail.first_seen),AppID:m.appid,原始ID:m.original_id,微信号:m.wechat_id,公众号ID:m.wechat_fakeid,包名:m.package_name,版本:m.version,首页路径:m.page_path,简介:m.description,备案号:detail.icp,种子根域名:m.ownership_seed_domain,主体查询来源:m.company_discovery_source,归属状态:ownershipLabel[detail.ownership_status],匹配依据:basisLabel[m.ownership_basis]||m.ownership_basis,已匹配主体:m.ownership_matched_company,本次主体清单:m.ownership_expected_companies}).filter(([,value])=>value!=null&&value!=='').map(([label,value])=><div key={label} className="grid grid-cols-[100px_1fr] gap-4 border-b border-slate-100 pb-3"><dt className="text-slate-500">{label}</dt><dd className="break-all whitespace-pre-wrap">{text(value)}</dd></div>)}</dl>
      {m.ownership_company_verification&&<div className="mt-6 rounded-xl border border-blue-100 bg-blue-50/50 p-4 text-xs leading-6"><b>公司主体核对依据</b><p>{text(m.ownership_company_verification.company_name)}</p><p>所属项目：{text(m.ownership_company_verification.project_name)}</p>{/^https?:\/\//i.test(String(m.ownership_company_verification.evidence_url||''))&&<a href={m.ownership_company_verification.evidence_url} target="_blank" rel="noreferrer" className="break-all text-blue-700 underline">查看官网 / 应用商店依据</a>}<p className="mt-2 text-slate-500">已核对该公司与项目的关联，并与采集到的公司字段比较；此记录不表示每个 AppID 都已完成官方认证核验。</p></div>}
      {m.ownership_review&&<div className="mt-6 rounded-xl bg-slate-50 p-4 text-xs leading-6"><b>人工核实记录</b><p>{text(m.ownership_review.note)}</p><p>{text(m.ownership_review.evidence_url)}</p><p>{fmtTime(m.ownership_review.reviewed_at)}</p></div>}
      {canReview&&<div className="mt-6 space-y-3 border-t border-slate-200 pt-6"><h4 className="text-sm font-medium">记录归属核实</h4><Field className="w-full" placeholder="官网 / 备案 / 小程序主体的证据链接（可选）" value={evidence} onChange={e=>setEvidence(e.target.value)}/><textarea className="w-full rounded-xl border border-slate-200 p-3 text-sm" rows={3} placeholder="核实依据（必填）" value={note} onChange={e=>setNote(e.target.value)}/><ErrorBanner message={reviewError}/><div className="flex gap-2"><Btn variant="primary" disabled={saving} onClick={()=>void review('confirmed')}>确认归属</Btn><Btn disabled={saving} onClick={()=>void review('rejected')}>排除归属</Btn></div></div>}
    </aside></div>}
  </div>;
}
