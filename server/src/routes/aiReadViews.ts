import type { FastifyInstance, FastifyRequest } from 'fastify';
import { z } from 'zod';
import { hasAiScope, requireAiScopes, requireAiToken, type AiScope } from '../auth';
import { db } from '../db';
import { vendorScopeSql, allowedVendorIds } from '../lib/vendorScope';
import { querySchema as MobileQuery, queryMobileAssets } from './mobileAssets';
import { LibraryQuery, LibraryStatsBody, queryAssetLibrary, queryLibraryHost, queryLibraryStats } from './library';
import { RuleMatchesQuery, queryRuleMatches } from './ruleMatches';
import { relationQuery, queryAssetRelations } from './intelligence';
import {AI_RATE_LIMIT} from '../lib/aiRateLimit';

const Bool = z.enum(['true','false','1','0']).transform(v => v === 'true' || v === '1');
const Raw = {include_raw: Bool.default('false')};
const ownership = ['all','verified','matched','pending','confirmed','rejected'] as const;
const Mobile = MobileQuery.extend({...Raw,ownership:z.enum(ownership).default('verified')}).strict();
const Library = LibraryQuery.strict();
const Rules = RuleMatchesQuery.extend({...Raw,include_total:Bool.default('false')}).strict();
const Relations = relationQuery.strict();
const Stats = LibraryStatsBody.omit({hosts:true}).extend({
  hosts: z.string().min(1).max(102400).transform(s => s.split(',').map(v => v.trim()).filter(Boolean))
    .pipe(z.array(z.string().min(1).max(512)).min(1).max(200)),
}).strict();
const Facts = z.object({
  page:z.coerce.number().int().min(1).max(1_000_000).default(1),
  size:z.coerce.number().int().min(1).max(200).default(50),
  include_total:Bool.default('false'),...Raw,
  asset_id:z.coerce.number().int().positive().optional(),
  host:z.string().trim().min(1).max(512).optional(),
  source:z.string().trim().max(64).optional(),
  category:z.string().trim().max(128).optional(),
  fact_key:z.string().trim().max(512).optional(),
  q:z.string().trim().max(1024).optional(),
  updated_after:z.string().datetime({offset:true}).optional(),
}).strict();

function options(...scopes:AiScope[]) {
  return {preHandler:[requireAiToken,requireAiScopes(...scopes)],config:{rateLimit:AI_RATE_LIMIT}};
}

function parsedRequest(req:FastifyRequest,query:unknown,body?:unknown):FastifyRequest {
  const copy=Object.create(req);
  Object.defineProperty(copy,'query',{value:query,enumerable:true});
  if(body!==undefined)Object.defineProperty(copy,'body',{value:body,enumerable:true});
  return copy;
}

function rawAccess(req:FastifyRequest,requested:boolean) {
  if(requested && !hasAiScope(req,'assets:raw'))
    throw Object.assign(new Error('assets:raw scope required'),{statusCode:403});
}

// Preserve normal view fields but never smuggle raw observation payloads through
// an alternate read endpoint. Rule-role masking has already run in shared views.
export function withoutRaw(value:any):any {
  if(Array.isArray(value))return value.map(withoutRaw);
  if(value && typeof value==='object')return Object.fromEntries(Object.entries(value)
    .filter(([key])=>!['raw','extra','metadata','raw_samples','context'].includes(key))
    .map(([key,v])=>[key,withoutRaw(v)]));
  return value;
}

export async function registerAiReadViews(app:FastifyInstance) {
  app.get('/api/ai/v1/mobile-assets',options('assets:read'),async req=>{
    const query=Mobile.parse(req.query||{});rawAccess(req,query.include_raw);
    const {include_raw,...filters}=query;
    const result=await queryMobileAssets(parsedRequest(req,filters));
    return {...result,total_exact:true,has_more:result.page*result.size<result.total,
      items:include_raw?result.items:result.items.map(item=>withoutRaw(item))};
  });
  app.get('/api/ai/v1/library',options('assets:read'),async req=>{
    const result=await queryAssetLibrary(parsedRequest(req,Library.parse(req.query||{})));
    return {...result,has_more:result.page*result.size<result.total,total_exact:true};
  });
  app.get('/api/ai/v1/library/stats',options('assets:read'),async req=>{
    const query=Stats.parse(req.query||{});
    return queryLibraryStats(parsedRequest(req,{},query));
  });
  app.get('/api/ai/v1/library/:host',options('assets:read','intelligence:read'),async(req,reply)=>{
    const query=z.object(Raw).strict().parse(req.query||{});rawAccess(req,query.include_raw);
    const result=await queryLibraryHost(req,reply);
    if(reply.sent)return;
    return query.include_raw?result:withoutRaw(result);
  });
  app.get('/api/ai/v1/rule-matches',options('intelligence:read'),async req=>{
    const query=Rules.parse(req.query||{});rawAccess(req,query.include_raw);
    const {include_raw,include_total,...filters}=query;
    const result=await queryRuleMatches(parsedRequest(req,filters),undefined,include_total);
    return include_raw?result:withoutRaw(result);
  });
  app.get('/api/ai/v1/relations',options('intelligence:read'),async(req,reply)=>
    queryAssetRelations(parsedRequest(req,Relations.parse(req.query||{})),reply));
  app.get('/api/ai/v1/facts',options('intelligence:read'),async req=>{
    const query=Facts.parse(req.query||{});rawAccess(req,query.include_raw);
    const scope=vendorScopeSql(await allowedVendorIds(req));
    const conditions=[scope.sql],params:any[]=[...scope.params];
    for(const [field,column] of [['asset_id','f.asset_id'],['host','a.host'],['source','f.source'],['category','f.category'],['fact_key','f.fact_key']] as const)
      if(query[field]){conditions.push(column+'=?');params.push(query[field]);}
    if(query.updated_after){conditions.push('f.last_seen>=?');params.push(query.updated_after);}
    if(query.q){conditions.push('(f.fact_key ILIKE ? OR f.fact_value ILIKE ?)');const like='%'+query.q.replace(/[\\%_]/g,'\\$&')+'%';params.push(like,like);}
    const where=conditions.join(' AND ');
    const total=query.include_total?Number((await db.prepare(`SELECT COUNT(*) count FROM asset_facts f JOIN assets_visible a ON a.id=f.asset_id WHERE ${where}`).get(...params)).count):null;
    const rows=await db.prepare(`SELECT f.id,f.asset_id,a.host,f.source,f.category,f.fact_key,f.fact_value,f.first_seen,f.last_seen,f.seen_count${query.include_raw?',f.metadata':''}
      FROM asset_facts f JOIN assets_visible a ON a.id=f.asset_id WHERE ${where}
      ORDER BY f.last_seen DESC,f.id DESC LIMIT ? OFFSET ?`).all(...params,query.size+(query.include_total?0:1),(query.page-1)*query.size);
    const parse=(v:unknown)=>{if(typeof v!=='string')return v;try{return JSON.parse(v);}catch{return v;}};
    return {items:rows.slice(0,query.size).map(r=>({...r,fact_value:parse(r.fact_value),...(query.include_raw?{metadata:parse(r.metadata)}:{})})),
      total,total_exact:total!==null,page:query.page,size:query.size,has_more:total===null?rows.length>query.size:query.page*query.size<total};
  });
}
