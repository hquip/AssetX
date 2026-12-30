import crypto from 'node:crypto';
import { db } from '../db';
import { probeWebsite } from '../lib/websiteProbe';
import { WebsiteCheckPool } from '../lib/websitePool';
import { claimWebsiteSites,discoverWebsiteSites,initWebsiteWatch,recordWebsiteResult,websiteWatchSettings } from '../lib/websiteWatch';

let stopped=false;
const abort=new AbortController(),owner=crypto.randomUUID();
const wait=(ms:number)=>new Promise(resolve=>setTimeout(resolve,ms));
const stop=()=>{stopped=true;abort.abort();};
process.once('SIGTERM',stop);process.once('SIGINT',stop);
function errorCode(error:unknown) {
  const code=String((error as any)?.code||'');
  const message=error instanceof Error?error.message:'';
  return ['target_not_public','request_timeout','monitor_stopped','response_aborted'].includes(message)?message
    : /^[A-Z0-9_]{1,80}$/.test(code)?code:'request_failed';
}
async function inventoryLoop() {
  while(!stopped) {
    try {await discoverWebsiteSites();} catch(error) {console.error(JSON.stringify({component:'website-inventory',error:errorCode(error)}));}
    await wait(2000);
  }
}
async function probeLoop() {
  const pool=new WebsiteCheckPool(error=>console.error(JSON.stringify({component:'website-result',error:errorCode(error)})));
  const requests=new Map<string,ReturnType<typeof probeWebsite>>();
  const inFlight=new Set<string>();
  let heartbeat=0;
  while(!stopped) {
    try {
      const settings=await websiteWatchSettings();
      if(Date.now()-heartbeat>5000){
        const lease=await db.prepare('UPDATE website_watch_settings SET worker_heartbeat=?,worker_lease_until=? WHERE id=1 AND worker_owner=?')
          .run(new Date().toISOString(),Date.now()+120000,owner);
        if(!lease.changes){stop();break;}
        heartbeat=Date.now();
      }
      if(!settings.enabled){await wait(1000);continue;}
      const available=Math.max(0,settings.concurrency-pool.size);
      const sites=available?await claimWebsiteSites(owner,{...settings,concurrency:available},Date.now(),[...inFlight]):[];
      for(const site of sites){inFlight.add(site.site_key);pool.run(async()=>{
        try {
          let result,request=requests.get(site.origin);
          try {
            if(!request){request=probeWebsite(site.origin,abort.signal);requests.set(site.origin,request);}
            result={snapshot:await request};
          } catch(error){result={error:errorCode(error)};}
          finally{if(requests.get(site.origin)===request)requests.delete(site.origin);}
          if(!stopped)await recordWebsiteResult(site,owner,result,settings.interval_minutes);
        }finally{inFlight.delete(site.site_key);}
      });}
      await pool.wait(500);
    }catch(error) {
      const code=errorCode(error);
      console.error(JSON.stringify({component:'website-monitor',error:code}));
      await db.prepare('UPDATE website_watch_settings SET last_error=? WHERE id=1').run(code).catch(()=>{});
      await wait(5000);
    }
  }
  await pool.drain();
}
try {
  await initWebsiteWatch();
  let acquired=false;
  while(!stopped&&!acquired) {
    const lease=await db.prepare(`UPDATE website_watch_settings SET worker_owner=?,worker_lease_until=?
      WHERE id=1 AND (worker_lease_until<? OR worker_owner=?)`).run(owner,Date.now()+120000,Date.now(),owner);
    acquired=lease.changes>0;
    if(!acquired)await wait(5000);
  }
  if(acquired&&!stopped)await Promise.all([inventoryLoop(),probeLoop()]);
} finally {
  await db.prepare(`UPDATE website_watch_settings SET worker_lease_until=0,worker_owner='' WHERE id=1 AND worker_owner=?`).run(owner).catch(()=>{});
  await db.close();
}
