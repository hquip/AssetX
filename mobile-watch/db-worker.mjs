import readline from 'node:readline';
import {db} from '/app/src/db.ts';
import {initMobileWatch,publishMobileWatch,ingestMobileWatchPage,getMobileWatchSettings} from '/app/src/lib/mobileWatch.ts';
await initMobileWatch();
for await(const line of readline.createInterface({input:process.stdin,crlfDelay:Infinity})){
 try{
  const input=JSON.parse(line);
  let result;
  if(input.action==='ingest') result=await ingestMobileWatchPage(input.rows,input.subjects,undefined,input.page_id);
  else if(input.action==='status') {await publishMobileWatch(input.status);result={ok:true};}
  else if(input.action==='vendors') result=await db.prepare('SELECT id,name FROM vendors').all();
  else if(input.action==='previous_status') { const row=await db.prepare('SELECT status FROM mobile_watch_status WHERE id=1').get();result=JSON.parse(row?.status || '{}');}
  else if(input.action==='settings') result=await getMobileWatchSettings();
  else if(input.action==='roots') result=input.vendor_ids.length ? await db.prepare(`SELECT v.name project_name,s.domain value FROM scopes s JOIN vendors v ON v.id=s.vendor_id WHERE v.id IN (${input.vendor_ids.map(()=>'?').join(',')})`).all(...input.vendor_ids) : [];
  else if(input.action==='subjects') result=await db.prepare(`SELECT DISTINCT v.name project_name,a.org name,
    CAST(a.extra AS jsonb)->'ownership_company_verification'->>'evidence_url' evidence_url,
    CASE WHEN CAST(a.first_seen AS timestamptz)<CAST(? AS timestamptz)
      OR CAST(a.extra AS jsonb)->'ownership_review'->>'status'='confirmed'
      OR CAST(a.extra AS jsonb)->'ownership_company_verification'->>'reviewed_at' IS NOT NULL
      THEN 'current_verified_membership' ELSE 'exact_domain_company_record' END basis
    FROM assets a JOIN vendors v ON v.id=a.vendor_id
    WHERE a.type IN ('app','miniapp','wechat') AND a.org IS NOT NULL
    AND COALESCE(CAST(a.extra AS jsonb)->'ownership_review'->>'status','')<>'rejected'
    AND (CAST(a.extra AS jsonb)->'ownership_review'->>'status'='confirmed'
      OR (CAST(a.extra AS jsonb)->'ownership_company_verification'->>'review_scope'='company_membership'
        AND CAST(a.extra AS jsonb)->'ownership_company_verification'->>'company_name'=a.org))`).all(process.env.MOBILE_WATCH_RECOVERY_BASELINE || '1970-01-01T00:00:00Z');
  else throw new Error('Unknown monitor operation');
  process.stdout.write(JSON.stringify({ok:true,result})+'\n');
 }catch(error){process.stdout.write(JSON.stringify({ok:false,error_type:error.name,code:error.code})+'\n');}
}
await db.close();
