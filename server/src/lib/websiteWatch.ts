import crypto from 'node:crypto';
import { db } from '../db';
import { websiteOrigin, websiteDifferences, type WebsiteSnapshot, type WebsiteDifference } from './websiteProbe';

export type WebsiteWatchSettings={enabled:boolean;interval_minutes:number;concurrency:number;mode:'all'|'selected';vendor_ids:number[]};
export async function initWebsiteWatch() {
  await db.exec(`CREATE TABLE IF NOT EXISTS website_watch_settings (
    id INTEGER PRIMARY KEY CHECK(id=1),enabled INTEGER NOT NULL DEFAULT 0,
    interval_minutes INTEGER NOT NULL DEFAULT 1440,concurrency INTEGER NOT NULL DEFAULT 40,
    mode TEXT NOT NULL DEFAULT 'all',vendor_ids TEXT NOT NULL DEFAULT '[]',updated_at TEXT NOT NULL,
    discovery_cursor BIGINT NOT NULL DEFAULT 0,discovery_next_at BIGINT NOT NULL DEFAULT 0,
    reconciled_at BIGINT NOT NULL DEFAULT 0,discovery_completed_at TEXT,
    worker_heartbeat TEXT,worker_owner TEXT NOT NULL DEFAULT '',worker_lease_until BIGINT NOT NULL DEFAULT 0,last_error TEXT NOT NULL DEFAULT '')`);
  await db.exec(`CREATE TABLE IF NOT EXISTS website_watch_sites (
    site_key TEXT PRIMARY KEY,origin TEXT NOT NULL,asset_id BIGINT NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    vendor_id BIGINT REFERENCES vendors(id) ON DELETE CASCADE,is_homepage INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,last_discovered_at TEXT NOT NULL,last_checked_at TEXT,
    baseline_at TEXT,snapshot TEXT,availability TEXT NOT NULL DEFAULT 'unknown',
    failure_streak INTEGER NOT NULL DEFAULT 0,last_error TEXT NOT NULL DEFAULT '',
    next_check_at BIGINT NOT NULL DEFAULT 0,lease_until BIGINT NOT NULL DEFAULT 0,lease_owner TEXT NOT NULL DEFAULT '')`);
  await db.exec(`CREATE INDEX IF NOT EXISTS idx_website_watch_due ON website_watch_sites(next_check_at,site_key)`);
  await db.exec(`CREATE INDEX IF NOT EXISTS idx_website_watch_vendor ON website_watch_sites(vendor_id,site_key)`);
  await db.exec(`CREATE TABLE IF NOT EXISTS website_watch_events (
    id TEXT PRIMARY KEY,site_key TEXT NOT NULL REFERENCES website_watch_sites(site_key) ON DELETE CASCADE,
    detected_at TEXT NOT NULL,changes TEXT NOT NULL)`);
  await db.exec(`CREATE INDEX IF NOT EXISTS idx_website_watch_events_recent ON website_watch_events(detected_at DESC,id DESC)`);
  await db.exec(`CREATE INDEX IF NOT EXISTS idx_website_watch_events_site ON website_watch_events(site_key,detected_at DESC)`);
  await db.prepare(`INSERT INTO website_watch_settings(id,updated_at) VALUES(1,?) ON CONFLICT(id) DO NOTHING`).run(new Date().toISOString());
}
export async function websiteWatchSettings():Promise<WebsiteWatchSettings & Record<string,any>> {
  const row=await db.prepare('SELECT * FROM website_watch_settings WHERE id=1').get();
  return {...row,enabled:Boolean(row.enabled),vendor_ids:JSON.parse(row.vendor_ids)};
}
export async function saveWebsiteWatchSettings(settings:WebsiteWatchSettings) {
  await db.prepare(`UPDATE website_watch_settings SET enabled=?,interval_minutes=?,concurrency=?,mode=?,vendor_ids=?,updated_at=?,last_error='' WHERE id=1`)
    .run(settings.enabled?1:0,settings.interval_minutes,settings.concurrency,settings.mode,JSON.stringify(settings.vendor_ids),new Date().toISOString());
}

export function siteKey(origin:string,vendorId:number|null) {return crypto.createHash('sha256').update(JSON.stringify([origin,vendorId])).digest('hex');}
export function websiteFailure(previous:string,streak:number) {
  return {availability:streak>=3?'unreachable':previous,confirmed:streak>=3&&previous!=='unreachable'};
}

/** Primary-key batches keep the initial inventory bounded, restartable and cheap. */
export async function discoverWebsiteSites(now=Date.now(),batchSize=3000) {
  const settings=await websiteWatchSettings();
  if (!settings.enabled || Number(settings.discovery_next_at)>now) return 0;
  let cursor=Number(settings.discovery_cursor);
  if (Number(settings.reconciled_at)+86400000<now) {
    cursor=0;
    await db.prepare('UPDATE website_watch_settings SET discovery_cursor=0,reconciled_at=? WHERE id=1').run(now);
  }
  const rows=await db.prepare(`SELECT id,type,url,vendor_id FROM assets_visible WHERE id>? ORDER BY id LIMIT ?`).all(cursor,batchSize);
  if (!rows.length) {
    await db.prepare(`UPDATE website_watch_settings SET discovery_next_at=?,discovery_completed_at=? WHERE id=1`).run(now+15*60000,new Date(now).toISOString());
    return 0;
  }
  const candidates=new Map<string,any>();
  for(const row of rows) {
    if(row.type!=='web')continue;
    const origin=websiteOrigin(row.url);
    if(!origin)continue;
    const key=siteKey(origin,row.vendor_id),isHome=new URL(row.url).pathname==='/'||new URL(row.url).pathname==='';
    if(!candidates.has(key)||isHome&&!candidates.get(key).is_homepage) candidates.set(key,{...row,origin,site_key:key,is_homepage:isHome?1:0});
  }
  const stamp=new Date(now).toISOString(),values=[...candidates.values()];
  // A statement contains at most 8,000 bound parameters, well below PostgreSQL's limit.
  for(let offset=0;offset<values.length;offset+=1000) {
    const page=values.slice(offset,offset+1000),params:any[]=[];
    const placeholders=page.map(row=>{params.push(row.site_key,row.origin,row.id,row.vendor_id,row.is_homepage,stamp,stamp);return '(?,?,?,?,?,?,?)';}).join(',');
    await db.prepare(`INSERT INTO website_watch_sites(site_key,origin,asset_id,vendor_id,is_homepage,created_at,last_discovered_at) VALUES ${placeholders}
      ON CONFLICT(site_key) DO UPDATE SET last_discovered_at=excluded.last_discovered_at,
      asset_id=CASE WHEN excluded.is_homepage=1 AND website_watch_sites.is_homepage=0 THEN excluded.asset_id ELSE website_watch_sites.asset_id END,
      is_homepage=CASE WHEN excluded.is_homepage=1 THEN 1 ELSE website_watch_sites.is_homepage END`).run(...params);
  }
  await db.prepare('UPDATE website_watch_settings SET discovery_cursor=?,last_error=\'\' WHERE id=1').run(rows[rows.length-1].id);
  return rows.length;
}

export async function claimWebsiteSites(owner:string,settings:WebsiteWatchSettings,now=Date.now(),inFlight:string[]=[]):Promise<any[]> {
  if(!settings.enabled || settings.mode==='selected'&&!settings.vendor_ids.length)return [];
  return db.transaction(async()=>{
    const restriction=settings.mode==='selected'?' AND s.vendor_id=ANY($4::bigint[])':'';
    const params:any[]=[now,Math.min(40,settings.concurrency),owner];
    if(settings.mode==='selected')params.push(settings.vendor_ids);
    // A request may outlive its DB lease; never dispatch it a second time in the
    // same worker and fill all concurrency slots with one unresolved promise.
    const exclusion=inFlight.length?` AND NOT (s.site_key=ANY($${params.length+1}::text[]))`:'';
    if(inFlight.length)params.push(inFlight);
    const result=await db.queryNative(`WITH due AS (
      SELECT s.site_key FROM website_watch_sites s JOIN assets_visible a ON a.id=s.asset_id
      WHERE s.next_check_at<=$1 AND s.lease_until<=$1 AND a.type='web'
      AND a.vendor_id IS NOT DISTINCT FROM s.vendor_id ${restriction} ${exclusion}
      ORDER BY s.next_check_at,s.site_key LIMIT $2 FOR UPDATE OF s SKIP LOCKED
    ) UPDATE website_watch_sites s SET lease_until=$1+120000,lease_owner=$3
      FROM due WHERE s.site_key=due.site_key RETURNING s.*`,params);
    return result.rows;
  });
}

async function appendWebsiteEvent(site:any,changes:WebsiteDifference[],snapshot:WebsiteSnapshot|null,stamp:string) {
  if(!changes.length)return;
  await db.prepare(`INSERT INTO website_watch_events(id,site_key,detected_at,changes) VALUES(?,?,?,?)`)
    .run(crypto.randomUUID(),site.site_key,stamp,JSON.stringify(changes));
  // Use a separate observation source. Existing asset values and collected evidence stay intact.
  const result=await db.prepare(`INSERT INTO asset_observations(asset_id,source,observed_at,content_hash,title,status_code,body_size,ip,server,risk,frameworks,metadata)
    VALUES(?,'website-watch',?,?,?,?,?,?,?,'info',?,?)`).run(site.asset_id,stamp,
      snapshot?.content_hash||crypto.createHash('sha256').update(JSON.stringify(changes)).digest('hex'),snapshot?.title||null,snapshot?.status_code||null,
      snapshot?.sampled_bytes??null,snapshot?.ip||null,snapshot?.server||null,JSON.stringify(snapshot?.fingerprints||[]),
      JSON.stringify({origin:site.origin,monitor:'website-watch',truncated:snapshot?.truncated??false,script_list:snapshot?.scripts||[]}));
  for(const change of changes) await db.prepare(`INSERT INTO asset_changes(asset_id,observation_id,source,field_name,old_value,new_value,detected_at)
    VALUES(?,?,'website-watch',?,?,?,?)`).run(site.asset_id,result.lastInsertRowid,'website_'+change.field,JSON.stringify(change.before),JSON.stringify(change.after),stamp);
}

export async function recordWebsiteResult(site:any,owner:string,result:{snapshot?:WebsiteSnapshot;error?:string},intervalMinutes:number,now=Date.now()) {
  return db.transaction(async()=>{
    const current=await db.prepare('SELECT * FROM website_watch_sites WHERE site_key=? AND lease_owner=? AND lease_until>?').get(site.site_key,owner,now);
    if(!current)return false;
    const asset=await db.prepare('SELECT type,url,vendor_id FROM assets_visible WHERE id=?').get(current.asset_id);
    if(!asset || asset.type!=='web' || asset.vendor_id!==current.vendor_id || websiteOrigin(asset.url)!==current.origin) {
      await db.prepare(`DELETE FROM website_watch_sites WHERE site_key=? AND lease_owner=?`).run(current.site_key,owner);
      return false;
    }
    const stamp=new Date(now).toISOString(),previous:WebsiteSnapshot|null=current.snapshot?JSON.parse(current.snapshot):null;
    let availability=current.availability,streak=current.failure_streak,next=now+intervalMinutes*60000;
    const changes:WebsiteDifference[]=[];
    if(result.snapshot) {
      if(previous)changes.push(...websiteDifferences(previous,result.snapshot));
      if(availability==='unreachable')changes.push({field:'availability',before:availability,after:'reachable'});
      availability='reachable';streak=0;
    }else if(result.error!=='target_not_public') {
      streak++;
      const failure=websiteFailure(availability,streak);
      if(failure.confirmed)changes.push({field:'availability',before:availability,after:failure.availability});
      availability=failure.availability;
      if(streak<3)next=now+Math.min(intervalMinutes,15)*60000;
    }
    await appendWebsiteEvent(current,changes,result.snapshot||previous,stamp);
    await db.prepare(`UPDATE website_watch_sites SET last_checked_at=?,baseline_at=CASE WHEN ?=1 AND baseline_at IS NULL THEN ? ELSE baseline_at END,
      snapshot=COALESCE(?,snapshot),availability=?,failure_streak=?,last_error=?,next_check_at=?,lease_until=0,lease_owner=''
      WHERE site_key=? AND lease_owner=?`).run(stamp,result.snapshot?1:null,stamp,result.snapshot?JSON.stringify(result.snapshot):null,
        availability,streak,result.error||'',next,current.site_key,owner);
    return true;
  });
}
