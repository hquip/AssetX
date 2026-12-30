import type { FastifyInstance, FastifyRequest } from 'fastify';
import { z } from 'zod';
import { db } from '../db';
import { requireAuth, requireOperator } from '../auth';
import { allowedVendorIds, canSeeVendor, vendorScopeFor } from '../lib/vendorScope';
import { invalidateCache } from '../lib/queryCache';
import { requireAdmin } from '../auth';
import { getMobileWatchStatus, getMobileWatchSettings, initMobileWatch } from '../lib/mobileWatch';

export const querySchema=z.object({
  page:z.coerce.number().int().min(1).default(1),size:z.coerce.number().int().min(1).max(200).default(30),
  type:z.enum(['all','app','miniapp','wechat']).default('all'),
  ownership:z.enum(['all','verified','matched','pending','confirmed','rejected']).default('all'),
  vendor_id:z.coerce.number().int().positive().optional(),q:z.string().trim().max(512).default(''),
  new_since:z.enum(['all','today','week','watch']).default('all'),
});
export const OWNERSHIP=`COALESCE((CAST(COALESCE(a.extra,'{}') AS jsonb)->'ownership_review')->>'status',CAST(COALESCE(a.extra,'{}') AS jsonb)->>'ownership_status','pending')`;
const searchKeys=['name','appid','original_id','wechat_id','wechat_fakeid','package_name'];
const SEARCH_TEXT=`concat_ws(' ',a.title,a.org,v.name,${searchKeys.map(key=>`CAST(COALESCE(a.extra,'{}') AS jsonb)->>'${key}'`).join(',')})`;
const parse=(value:unknown)=>{if(typeof value!=='string')return value;try{return JSON.parse(value);}catch{return null;}};

export default async function mobileAssetRoutes(app:FastifyInstance) {
  await initMobileWatch();
  app.get('/api/mobile-assets/watch',{preHandler:requireAdmin},async(_req,reply)=>{
    reply.header('Cache-Control','private, no-store');
    const settings=await getMobileWatchSettings();
    return {watch:{...await getMobileWatchStatus(),enabled:settings.enabled},settings,
      projects:await db.prepare("SELECT id,name FROM vendors WHERE region='domestic' ORDER BY name,id").all()};
  });
  app.put('/api/mobile-assets/watch/settings',{preHandler:requireAdmin},async(req,reply)=>{
    const input=z.object({enabled:z.boolean(),selected_vendor_ids:z.array(z.number().int().positive()).max(10000).transform(ids=>[...new Set(ids)])}).strict().parse(req.body);
    if(input.enabled && !input.selected_vendor_ids.length)return reply.code(400).send({error:'请至少勾选一个 SRC 项目'});
    if(input.selected_vendor_ids.length){
      const found=await db.prepare(`SELECT id FROM vendors WHERE region='domestic' AND id IN (${input.selected_vendor_ids.map(()=>'?').join(',')})`).all(...input.selected_vendor_ids);
      if(found.length!==input.selected_vendor_ids.length)return reply.code(400).send({error:'所选项目已不存在或不属于国内 SRC'});
    }
    await db.prepare('UPDATE mobile_watch_settings SET enabled=?,selected_vendor_ids=?,updated_at=? WHERE id=1')
      .run(input.enabled?1:0,JSON.stringify(input.selected_vendor_ids),new Date().toISOString());
    return {ok:true,settings:await getMobileWatchSettings()};
  });
  app.get('/api/mobile-assets',{preHandler:requireAuth},queryMobileAssets);

  app.patch('/api/mobile-assets/:id/ownership',{preHandler:requireOperator},async(req,reply)=>{
    const id=z.coerce.number().int().positive().parse((req.params as any).id);
    const row=await db.prepare("SELECT id,vendor_id,extra FROM assets_visible WHERE id=? AND type IN ('app','miniapp','wechat')").get(id) as any;
    if(!row || !canSeeVendor(await allowedVendorIds(req),row.vendor_id))return reply.code(404).send({error:'not found'});
    const body=z.object({status:z.enum(['confirmed','rejected']),note:z.string().trim().min(1).max(4096),evidence_url:z.string().trim().max(4096).optional()}).parse(req.body);
    if(body.evidence_url && !/^https?:\/\//i.test(body.evidence_url))return reply.code(400).send({error:'证据链接应为 HTTP/HTTPS 地址'});
    const review={...body,reviewer_id:(req as any).user.uid,reviewed_at:new Date().toISOString()};
    // JSONB patch preserves concurrently ingested details instead of rewriting a stale whole extra object.
    await db.prepare("UPDATE assets SET extra=jsonb_set(CAST(COALESCE(extra,'{}') AS jsonb),'{ownership_review}',CAST(? AS jsonb),true)::text WHERE id=?").run(JSON.stringify(review),id);
    invalidateCache();return {ok:true,ownership_status:body.status,review};
  });
}


export async function queryMobileAssets(req: FastifyRequest) {
  const qp=querySchema.parse(req.query||{}),scope=await vendorScopeFor(req);
  const cond=["a.type IN ('app','miniapp','wechat')",scope.sql],params:any[]=[...scope.params];
  if(qp.vendor_id){cond.push('a.vendor_id=?');params.push(qp.vendor_id);}
  const mobileFilters=await mobileTimeOwnershipFilters(qp);
  cond.push(...mobileFilters.conditions);params.push(...mobileFilters.params);
  if(qp.q){
    const like='%'+qp.q.replace(/[\\%_]/g,character=>'\\'+character)+'%';
    cond.push(`${SEARCH_TEXT} ILIKE ? ESCAPE '\\'`);params.push(like);
  }
  const where=cond.join(' AND '),counts:Record<string,number>={app:0,miniapp:0,wechat:0};
  const grouped=await db.prepare(`SELECT a.type,count(*) count FROM assets_visible a LEFT JOIN vendors v ON v.id=a.vendor_id WHERE ${where} GROUP BY a.type`).all(...params);
  for(const row of grouped as any[])counts[row.type]=Number(row.count);
  const total=qp.type==='all'?Object.values(counts).reduce((sum,count)=>sum+count,0):counts[qp.type];
  if(qp.type!=='all'){cond.push('a.type=?');params.push(qp.type);}
  const items=(await db.prepare(`SELECT a.*,v.name vendor_name,${OWNERSHIP} ownership_status
    FROM assets_visible a LEFT JOIN vendors v ON v.id=a.vendor_id WHERE ${cond.join(' AND ')}
    ORDER BY a.last_seen DESC,a.id DESC LIMIT ? OFFSET ?`).all(...params,qp.size,(qp.page-1)*qp.size)).map((item:any)=>({...item,extra:parse(item.extra),raw:parse(item.raw),tags:parse(item.tags)}));
  return {total,page:qp.page,size:qp.size,counts,items};
}


export async function mobileTimeOwnershipFilters(qp: {new_since?: string; ownership?: string}) {
  const conditions: string[] = [], params: string[] = [];
  if(qp.new_since && qp.new_since !== 'all') {
    const today=new Date(Date.now()+8*3600_000).toISOString().slice(0,10);
    const cutoff=qp.new_since==='watch' ? (await getMobileWatchStatus())?.started_at
      : qp.new_since==='today' ? new Date(today+'T00:00:00+08:00').toISOString()
      : new Date(Date.now()-7*86400_000).toISOString();
    if(cutoff){conditions.push('CAST(a.first_seen AS timestamptz)>=CAST(? AS timestamptz)');params.push(cutoff);}
    else conditions.push('1=0');
  }
  if(qp.ownership==='verified')conditions.push(`${OWNERSHIP} IN ('matched','confirmed')`);
  else if(qp.ownership && qp.ownership!=='all'){conditions.push(`${OWNERSHIP}=?`);params.push(qp.ownership);}
  return {conditions,params};
}
