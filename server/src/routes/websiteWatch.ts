import type { FastifyInstance } from 'fastify';
import { z } from 'zod';
import { db } from '../db';
import { requireAdmin,requireAuth } from '../auth';
import { allowedVendorIds,vendorScopeSql } from '../lib/vendorScope';
import { initWebsiteWatch,saveWebsiteWatchSettings,websiteWatchSettings } from '../lib/websiteWatch';

const querySchema=z.object({page:z.coerce.number().int().min(1).max(100000).default(1),size:z.coerce.number().int().min(1).max(100).default(30),
  vendor_id:z.coerce.number().int().positive().optional(),q:z.string().max(253).default(''),tab:z.enum(['sites','changes']).default('changes'),
  include_counts:z.enum(['0','1']).default('1')});
export default async function websiteWatchRoutes(app:FastifyInstance) {
  await initWebsiteWatch();
  // Counts are shared only for the exact current visibility/filter combination.
  // Pagination and tab changes reuse them for 30s; concurrent requests share one query.
  const countsCache=new Map<string,{value?:any;updatedAt?:string;expires:number;pending?:Promise<any>}>();
  let counting=0;
  const filters=(ids:number[]|null,qp:z.infer<typeof querySchema>)=>{
    const scope=vendorScopeSql(ids,'s');
    const conditions=[scope.sql,'a.vendor_id IS NOT DISTINCT FROM s.vendor_id'],params:any[]=[...scope.params];
    if(qp.vendor_id){conditions.push('s.vendor_id=?');params.push(qp.vendor_id);}
    if(qp.q){conditions.push('s.origin ILIKE ?');params.push('%'+qp.q.replace(/[\\%_]/g,'\\$&')+'%');}
    return {where:conditions.join(' AND '),params};
  };
  const getCounts=async(ids:number[]|null,qp:z.infer<typeof querySchema>)=>{
    const key=JSON.stringify([ids===null?null:[...ids].sort((a,b)=>a-b),qp.vendor_id??null,qp.q]);
    let entry=countsCache.get(key);
    if(entry?.value&&entry.expires>Date.now())return {counts:entry.value,counts_updated_at:entry.updatedAt};
    if(entry?.pending)return entry.value
      ? {counts:entry.value,counts_updated_at:entry.updatedAt,counts_stale:true}
      : entry.pending;
    if(counting>=2)throw Object.assign(new Error('统计正在更新，请稍后刷新'),{statusCode:503});
    if(countsCache.size>=64){
      for(const [old,cached] of countsCache){if(!cached.pending){countsCache.delete(old);break;}}
    }
    entry??={expires:0};countsCache.set(key,entry);counting++;
    const current=entry,{where,params}=filters(ids,qp);
    const unfiltered=ids===null&&!qp.vendor_id&&!qp.q;
    current.pending=db.transaction(async()=>{
      // Avoid JIT startup costs; give the unfiltered full-table stats enough work_mem,
      // 2 parallel workers, and timeout headroom so cold cache refreshes do not 503.
      await db.exec("SET LOCAL jit=off");
      await db.exec(unfiltered?"SET LOCAL statement_timeout='90000'":"SET LOCAL statement_timeout='30000'");
      await db.exec(unfiltered?"SET LOCAL work_mem='160MB'":"SET LOCAL work_mem='64MB'");
      if(unfiltered){
        await db.exec('SET LOCAL enable_nestloop=off');
      }
      const counts=await db.prepare(`SELECT count(*) total,count(*) FILTER(WHERE s.last_checked_at IS NOT NULL) checked,
        count(*) FILTER(WHERE s.baseline_at IS NOT NULL) baselined,
        count(*) FILTER(WHERE s.availability='unreachable') unreachable,
        count(*) FILTER(WHERE s.last_error='target_not_public') blocked,
        count(*) FILTER(WHERE s.next_check_at<=?) due
        FROM website_watch_sites s JOIN assets_visible a ON a.id=s.asset_id WHERE ${where}`).get(Date.now(),...params);
      current.value=counts;current.updatedAt=new Date().toISOString();current.expires=Date.now()+(unfiltered?600000:60000);
      return {counts,counts_updated_at:current.updatedAt};
    }).catch(error=>{
      if((error as any).code==='57014')throw Object.assign(new Error('统计查询超时，请稍后重试'),{statusCode:503});
      throw error;
    }).finally(()=>{current.pending=undefined;counting--;if(!current.value)countsCache.delete(key);});
    if(current.value){
      void current.pending.catch(()=>{current.expires=Date.now()+10000;});
      return {counts:current.value,counts_updated_at:current.updatedAt,counts_stale:true};
    }
    return current.pending;
  };
  // Keep the unfiltered admin stats cache warm in the background so first paint does not block.
  let warmTimer:ReturnType<typeof setTimeout>|undefined;
  let warmInterval:ReturnType<typeof setInterval>|undefined;
  const warmDefaultStats=()=>{
    const def=querySchema.parse({});
    if(counting>0)return;
    void getCounts(null,def).catch(err=>app.log.warn({err:String((err as any)?.message||err)},'website-watch stats warm-up skipped'));
  };
  app.addHook('onReady',async()=>{
    warmTimer=setTimeout(warmDefaultStats,8000);
    warmInterval=setInterval(warmDefaultStats,600000);
  });
  app.addHook('onClose',async()=>{
    if(warmTimer)clearTimeout(warmTimer);
    if(warmInterval)clearInterval(warmInterval);
  });
  app.get('/api/website-watch/stats',{preHandler:requireAuth},async(req,reply)=>{
    reply.header('Cache-Control','private, no-store');
    return getCounts(await allowedVendorIds(req),querySchema.parse(req.query));
  });
  app.get('/api/website-watch',{preHandler:requireAuth},async(req,reply)=>{
    reply.header('Cache-Control','private, no-store');
    const qp=querySchema.parse(req.query),ids=await allowedVendorIds(req),{where,params}=filters(ids,qp);
    const admin=(req as any).user.role==='admin';
    const settings=admin?await websiteWatchSettings():null;
    let items:any[];
    if(qp.tab==='changes')items=await db.prepare(`SELECT e.id,e.detected_at,e.changes,s.origin,s.asset_id,s.vendor_id,v.name vendor_name
      FROM website_watch_events e JOIN website_watch_sites s ON s.site_key=e.site_key JOIN assets_visible a ON a.id=s.asset_id
      LEFT JOIN vendors v ON v.id=s.vendor_id WHERE ${where} ORDER BY e.detected_at DESC NULLS LAST,e.id DESC NULLS LAST LIMIT ? OFFSET ?`)
      .all(...params,qp.size+1,(qp.page-1)*qp.size);
    else items=await db.prepare(`SELECT s.site_key,s.origin,s.asset_id,s.vendor_id,v.name vendor_name,s.last_checked_at,s.baseline_at,
      s.availability,s.failure_streak,s.last_error,s.next_check_at,s.snapshot
      FROM website_watch_sites s JOIN assets_visible a ON a.id=s.asset_id LEFT JOIN vendors v ON v.id=s.vendor_id
      WHERE ${where} ORDER BY s.site_key LIMIT ? OFFSET ?`).all(...params,qp.size+1,(qp.page-1)*qp.size);
    const has_more=items.length>qp.size;
    items=items.slice(0,qp.size).map(row=>({...row,changes:row.changes?JSON.parse(row.changes):undefined,snapshot:row.snapshot?JSON.parse(row.snapshot):undefined}));
    const vendors=ids===null?await db.prepare('SELECT id,name FROM vendors ORDER BY name,id').all()
      :ids.length?await db.prepare(`SELECT id,name FROM vendors WHERE id IN (${ids.map(()=>'?').join(',')}) ORDER BY name,id`).all(...ids):[];
    const stats=qp.include_counts==='1'?await getCounts(ids,qp):{counts:null,counts_updated_at:null};
    return {settings,...stats,items,has_more,page:qp.page,size:qp.size,vendors};
  });
  app.put('/api/website-watch/settings',{preHandler:requireAdmin},async req=>{
    const settings=z.object({enabled:z.boolean(),interval_minutes:z.number().int().min(60).max(43200),concurrency:z.number().int().min(1).max(40),
      mode:z.enum(['all','selected']),vendor_ids:z.array(z.number().int().positive()).max(10000).transform(ids=>[...new Set(ids)])}).strict().parse(req.body);
    if(settings.mode==='selected') {
      if(settings.enabled&&!settings.vendor_ids.length)throw Object.assign(new Error('请至少选择一个项目'),{statusCode:400});
      if(settings.vendor_ids.length) {
        const found=await db.prepare(`SELECT id FROM vendors WHERE id IN (${settings.vendor_ids.map(()=>'?').join(',')})`).all(...settings.vendor_ids);
        if(found.length!==settings.vendor_ids.length)throw Object.assign(new Error('所选项目不存在'),{statusCode:400});
      }
    }
    await saveWebsiteWatchSettings(settings);return {ok:true,settings:await websiteWatchSettings()};
  });
}
