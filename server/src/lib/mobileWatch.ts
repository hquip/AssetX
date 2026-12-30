import { db } from '../db';
import { normalizeAsset } from './normalize';
import { ingestBatch } from './ingest';

export async function initMobileWatch() {
  await db.exec(`CREATE TABLE IF NOT EXISTS mobile_watch_status (
    id INTEGER PRIMARY KEY CHECK(id=1), started_at TEXT NOT NULL, status TEXT NOT NULL DEFAULT '{}'
  )`);
  await db.prepare('INSERT INTO mobile_watch_status(id,started_at) VALUES(1,?) ON CONFLICT(id) DO NOTHING').run(new Date().toISOString());
  await db.exec(`CREATE TABLE IF NOT EXISTS mobile_watch_page_receipts (
    page_id TEXT PRIMARY KEY, receipt TEXT NOT NULL, created_at TEXT NOT NULL
  )`);
  await db.exec(`CREATE TABLE IF NOT EXISTS mobile_watch_settings (
    id INTEGER PRIMARY KEY CHECK(id=1), enabled INTEGER NOT NULL DEFAULT 0 CHECK(enabled IN (0,1)),
    selected_vendor_ids TEXT NOT NULL DEFAULT '[]', updated_at TEXT NOT NULL
  )`);
  await db.prepare('INSERT INTO mobile_watch_settings(id,updated_at) VALUES(1,?) ON CONFLICT(id) DO NOTHING').run(new Date().toISOString());
}
export async function getMobileWatchSettings() {
  const row=await db.prepare('SELECT enabled,selected_vendor_ids,updated_at FROM mobile_watch_settings WHERE id=1').get();
  return {enabled:Boolean(row?.enabled),selected_vendor_ids:JSON.parse(row?.selected_vendor_ids || '[]') as number[],updated_at:row?.updated_at};
}
export async function publishMobileWatch(status: Record<string, unknown>) {
  await db.prepare('UPDATE mobile_watch_status SET status=? WHERE id=1').run(JSON.stringify(status));
}
export async function getMobileWatchStatus() {
  const row = await db.prepare('SELECT started_at,status FROM mobile_watch_status WHERE id=1').get();
  if (!row) return null;
  return {started_at: row.started_at, ...JSON.parse(row.status || '{}')};
}
function normalizedCompany(value: string): string {
  return value.normalize('NFKC').replace(/\s/g,'').toLowerCase();
}
function pick(record: Record<string, any>, paths: string[]): string {
  for (const path of paths) {
    const value=path.split('.').reduce<any>((obj,key) => obj?.[key],record);
    if (value===undefined || value===null || value==='') continue;
    return typeof value==='object' ? JSON.stringify(value) : String(value).trim();
  }
  return '';
}
type Company = {name: string; project_name: string; project_id: number; evidence_url?: string};
export function mobileWatchAsset(row: Record<string, any>, subjects: Company[], observedAt: string) {
  const owners=Array.isArray(row.company) ? row.company : typeof row.company==='string' ? [row.company] : [];
  const matches=subjects.filter(s => owners.some(owner => typeof owner==='string' && normalizedCompany(owner)===normalizedCompany(s.name)));
  if (new Set(matches.map(s => s.project_id)).size!==1) return null;
  const company=matches[0], platform=pick(row,['type','msg.type']);
  const type:'app'|'miniapp'|'wechat'=/小程序|miniapp/i.test(platform) ? 'miniapp' : /公众号|wechat/i.test(platform) ? 'wechat' : 'app';
  const name=pick(row,['title','app_name','name']);
  const extra: Record<string, any> = {asset_type:type,app_type:platform,name,collector_source:'zerozone-apk',
    ownership_status:'matched',ownership_basis:'provider_company_exact',ownership_matched_company:company.name,
    ownership_expected_companies:JSON.stringify(matches.map(s => s.name)),provider_company:company.name,
    provider_companies:JSON.stringify(owners),mobile_watch_detected_at:observedAt,
    ownership_company_verification:{company_name:company.name,project_name:company.project_name,
      evidence_url:company.evidence_url,review_scope:'company_membership',individual_application_certified:false}};
  const fields: Record<string,string[]> = {
    appid:['msg.app_id','msg.appid','appid','app_id'],package_name:['msg.package_name','package_name','msg.package','msg.ext_information.package_name'],
    bundle_id:['msg.bundle_id','bundle_id','msg.ext_information.bundle_id'],original_id:['msg.original_id','original_id','msg.principal_id','msg.gh_id'],
    wechat_id:['msg.wechat_id','wechat_id'],wechat_fakeid:['msg.wechat_fakeid','wechat_fakeid'],provider_id:['_id','id'],
    version:['msg.version','version','app_version','msg.ext_information.version'],description:['msg.introduction','description','msg.description','brief'],
    page_path:['msg.page_path','page_path','msg.path','msg.ext_information.page_path','msg.ext_information.path'],
    icon_url:['msg.iconUrl','iconUrl','msg.icon_url','icon_url','icon'],qr_code_url:['msg.code','qr_code_url'],
    provider_updated_at:['timestamp_update','update_time'],provider_created_at:['timestamp'],
    app_url:['msg.app_url','app_url','url','msg.url'],
  };
  for (const [key,paths] of Object.entries(fields)) {const value=pick(row,paths);if(value)extra[key]=value;}
  if (type==='miniapp' && !extra.original_id && String(extra.wechat_id || '').startsWith('gh_')) extra.original_id=extra.wechat_id;
  if (!name && !['appid','package_name','bundle_id','original_id','wechat_id','wechat_fakeid','provider_id'].some(k=>extra[k])) return null;
  return {type,title:name || '[移动资产]',org:company.name,vendor:company.project_name,risk:'info' as const,source:'ghost',
    first_seen:observedAt,last_seen:observedAt,tags:['mobile','zerozone','daily-watch'],extra};
}

async function ingestPage(rows: Record<string, any>[], subjects: Company[], observedAt: string) {
  const candidates=rows.map(row=>mobileWatchAsset(row,subjects,observedAt)).filter((x): x is NonNullable<typeof x> => x!==null);
  const unique=new Map<string,typeof candidates[number]>();
  for (const asset of candidates) unique.set(normalizeAsset(asset,'ghost').dedup_key,asset);
  const keys=[...unique.keys()];
  const existing=keys.length ? await db.prepare(`SELECT dedup_key FROM assets WHERE dedup_key IN (${keys.map(()=>'?').join(',')})`).all(...keys) : [];
  const known=new Set(existing.map(row=>row.dedup_key));
  const assets=[...unique].filter(([key])=>!known.has(key)).map(([,asset])=>asset);
  const receipt=assets.length ? await ingestBatch({source:'ghost',assets},'ghost',{lockSource:true}) : {inserted:0,updated:0,skipped:0,total:0};
  return {received:rows.length,unique:candidates.length,known:known.size,unmatched:rows.length-candidates.length,
    inserted:receipt.inserted,updated:receipt.updated,skipped:receipt.skipped};
}
export async function ingestMobileWatchPage(rows: Record<string, any>[], subjects: Company[], observedAt = new Date().toISOString(), pageId?: string) {
  if (!pageId) return ingestPage(rows,subjects,observedAt);
  return db.transaction(async () => {
    const previous=await db.prepare('SELECT receipt FROM mobile_watch_page_receipts WHERE page_id=?').get(pageId);
    if (previous) return JSON.parse(previous.receipt);
    const receipt=await ingestPage(rows,subjects,observedAt);
    await db.prepare('INSERT INTO mobile_watch_page_receipts(page_id,receipt,created_at) VALUES(?,?,?)').run(pageId,JSON.stringify(receipt),observedAt);
    return receipt;
  });
}
