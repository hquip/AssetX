import readline from 'node:readline';
import crypto from 'node:crypto';
import {db} from '/app/src/db.ts';
import {ensureVendor,ensureScope,upsertAsset,upsertTask,normalizeVendorKey} from '/app/src/lib/store.ts';
import {normalizeAsset} from '/app/src/lib/normalize.ts';
import {websiteOrigin,probeWebsite} from '/app/src/lib/websiteProbe.ts';
import {scopeDomain} from '/app/src/lib/scopeDomain.ts';
import {buildObservationSnapshot,observationHash} from '/app/src/lib/intelligence.ts';
const parse=value=>{if(typeof value==='string'){try{return JSON.parse(value);}catch{return {};}}return value||{};};
const time=value=>{if(!value)return null;const date=new Date(String(value).includes('T')?value:String(value).replace(' ','T')+'+08:00');return Number.isFinite(+date)?date.toISOString():null;};
await db.exec(`CREATE TABLE IF NOT EXISTS bdziyi_source_records (
  project_key TEXT NOT NULL,kind TEXT NOT NULL,identity TEXT NOT NULL,digest TEXT NOT NULL,raw TEXT NOT NULL,
  asset_id BIGINT REFERENCES assets(id) ON DELETE SET NULL,vendor_id BIGINT REFERENCES vendors(id) ON DELETE SET NULL,
  status TEXT NOT NULL,first_seen TEXT NOT NULL,last_seen TEXT NOT NULL,PRIMARY KEY(project_key,kind,identity))`);
await db.exec('CREATE INDEX IF NOT EXISTS idx_bdziyi_records_vendor ON bdziyi_source_records(vendor_id,kind)');

async function resolveProject(input){
  const name=input.name.trim(),region=input.region;
  const all=await db.prepare('SELECT id,name,region FROM vendors').all();
  let matches=all.filter(v=>v.name===name);
  if(!matches.length)matches=all.filter(v=>normalizeVendorKey(v.name)===normalizeVendorKey(name)&&v.region===region);
  if(matches.length>1)return {status:'ambiguous_vendor',vendor_id:null,vendor_name:name};
  let vendor=matches[0];
  if(!vendor){
    const id=await ensureVendor(name,'BDZiyi SRC source catalog');
    vendor=await db.prepare('SELECT id,name,region FROM vendors WHERE id=?').get(id);
    if(!all.some(v=>v.id===id))await db.prepare('UPDATE vendors SET region=? WHERE id=?').run(region,id);
  }
  return {status:'ok',vendor_id:vendor.id,vendor_name:vendor.name};
}
async function ingest(input){
  const receipts=[];
  for(const item of input.items){
    const outcome=await db.transaction(async()=>{
      const prior=await db.prepare('SELECT digest,status,asset_id FROM bdziyi_source_records WHERE project_key=? AND kind=? AND identity=?')
        .get(input.project_key,item.kind,item.identity);
      if(prior?.digest===item.digest)return {identity:item.identity,kind:item.kind,status:prior.status,asset_id:prior.asset_id,unchanged:true};
      const row=item.row,observed=new Date().toISOString(),provenance={provider:'bdziyi-srcinfo',provider_url:'https://bdziyi.com/srcinfo/#home',project_name:input.project_name,
        provider_first_seen:row.first_seen_at,provider_last_changed:row.last_changed_at,provider_digest:item.digest};
      let record;
      if(item.kind==='domain')record={type:'domain',host:row.domain,domain:row.domain,
        cname:row.type==='CNAME'?row.record?.[0]:null,extra:{bdziyi_srcinfo:provenance,dns_records:row.record,dns_ips:row.ips,dns_type:row.type}};
      else record={type:'web',url:row.site,title:row.title||null,status_code:Number(row.status)||null,ip:row.ip||null,
        frameworks:row.finger||[],extra:{bdziyi_srcinfo:provenance}};
      const normalized=normalizeAsset({...record,source:'srcinfo',first_seen:time(row.first_seen_at)||observed,last_seen:time(row.last_changed_at)||observed},'srcinfo');
      let status=item.allowed?'delivered':'delivered_outside_declared_scope',assetId=null;
      if(item.kind==='domain'&&!scopeDomain(row.domain)||item.kind==='site'&&!websiteOrigin(row.site))status='invalid_target';
      if(status.startsWith('delivered')){
        let existing=await db.prepare('SELECT id,vendor_id FROM assets WHERE type=? AND dedup_key=?').get(normalized.type,normalized.dedup_key);
        if(!existing && item.kind==='domain')existing=await db.prepare('SELECT id,vendor_id FROM assets WHERE type=? AND host=? ORDER BY id LIMIT 1').get(normalized.type,normalized.host);
        if(existing?.vendor_id && existing.vendor_id!==input.vendor_id){status='linked_existing_other_vendor';assetId=existing.id;}
        else {
          normalized.extra={...normalized.extra,bdziyi_srcinfo:{...provenance,within_declared_scope:item.allowed,ownership_basis:'provider_project_claim'}};
          let scopeId=null;
          if(normalized.domain && input.vendor_id!=null){
            const scope=await db.prepare('SELECT id,vendor_id FROM scopes WHERE domain=?').get(normalized.domain);
            if(!scope)scopeId=await ensureScope(normalized.domain,input.vendor_id);
            else if(scope.vendor_id===input.vendor_id)scopeId=scope.id;
          }
          if(existing){
            assetId=existing.id;
            // Source catalog dates cannot overwrite the current measured state or original raw payload.
            await db.prepare(`INSERT INTO asset_sources(asset_id,source,first_seen,last_seen,metadata) VALUES(?,'srcinfo',?,?,?)
              ON CONFLICT(asset_id,source) DO UPDATE SET last_seen=excluded.last_seen,metadata=excluded.metadata`)
              .run(assetId,observed,observed,JSON.stringify(provenance));
          }else assetId=(await upsertAsset(normalized,{vendorId:input.vendor_id,scopeId})).id;
        }
      }
      await db.prepare(`INSERT INTO bdziyi_source_records(project_key,kind,identity,digest,raw,asset_id,vendor_id,status,first_seen,last_seen) VALUES(?,?,?,?,?,?,?,?,?,?)
        ON CONFLICT(project_key,kind,identity) DO UPDATE SET digest=excluded.digest,raw=excluded.raw,asset_id=excluded.asset_id,status=excluded.status,last_seen=excluded.last_seen`)
        .run(input.project_key,item.kind,item.identity,item.digest,JSON.stringify(row),assetId,input.vendor_id,status,observed,observed);
      return {identity:item.identity,kind:item.kind,status,asset_id:assetId,unchanged:false};
    });
    receipts.push(outcome);
  }
  return receipts;
}

async function ingestBulk(input){
  return db.transaction(async()=>{
    const observed=new Date().toISOString();
    const before=(await db.queryNative(`SELECT p.kind,p.identity,p.digest,p.status,p.asset_id FROM bdziyi_source_records p
      JOIN jsonb_to_recordset($2::jsonb) AS r(kind text,identity text) ON r.kind=p.kind AND r.identity=p.identity WHERE p.project_key=$1`,
      [input.project_key,JSON.stringify(input.items.map(i=>({kind:i.kind,identity:i.identity})))])).rows;
    const prior=new Map(before.map(r=>[r.kind+'|'+r.identity,r]));
    const items=[],receipts=[];
    for(const item of input.items){
      const old=prior.get(item.kind+'|'+item.identity);
      if(old?.digest===item.digest){receipts.push({identity:item.identity,kind:item.kind,status:old.status,asset_id:old.asset_id,unchanged:true});continue;}
      const row=item.row,provenance={provider:'bdziyi-srcinfo',provider_url:'https://bdziyi.com/srcinfo/#home',project_name:input.project_name,
        provider_first_seen:row.first_seen_at,provider_last_changed:row.last_changed_at,provider_digest:item.digest,within_declared_scope:item.allowed,ownership_basis:'provider_project_claim'};
      const record=item.kind==='domain'?{type:'domain',host:row.domain,domain:row.domain,cname:row.type==='CNAME'?row.record?.[0]:null,
        extra:{bdziyi_srcinfo:provenance,dns_records:row.record,dns_ips:row.ips,dns_type:row.type}}
        :{type:'web',url:row.site,title:row.title||null,status_code:Number(row.status)||null,ip:row.ip||null,frameworks:row.finger||[],extra:{bdziyi_srcinfo:provenance}};
      const normalized=normalizeAsset({...record,source:'srcinfo',first_seen:time(row.first_seen_at)||observed,last_seen:time(row.last_changed_at)||observed},'srcinfo');
      const valid=item.kind==='domain'?Boolean(scopeDomain(row.domain)):Boolean(websiteOrigin(row.site));
      items.push({...item,normalized,provenance,status:valid?(item.allowed?'delivered':'delivered_outside_declared_scope'):'invalid_target',asset_id:null});
    }
    if(!items.length)return receipts;
    const valid=items.filter(i=>i.status!=='invalid_target');
    const keyRows=(await db.queryNative(`SELECT a.id,a.type,a.dedup_key,a.vendor_id FROM assets a
      JOIN jsonb_to_recordset($1::jsonb) AS r(type text,dedup_key text) ON a.type=r.type AND a.dedup_key=r.dedup_key`,
      [JSON.stringify(valid.map(i=>({type:i.normalized.type,dedup_key:i.normalized.dedup_key})))])).rows;
    const byKey=new Map(keyRows.map(r=>[r.type+'|'+r.dedup_key,r]));
    const missingDomains=valid.filter(i=>i.kind==='domain'&&!byKey.has(i.normalized.type+'|'+i.normalized.dedup_key));
    const domainRows=missingDomains.length?(await db.queryNative(`SELECT DISTINCT ON (host) id,vendor_id,host FROM assets
      WHERE type='domain' AND host=ANY($1::text[]) ORDER BY host,id`,[missingDomains.map(i=>i.normalized.host)])).rows:[];
    const byHost=new Map(domainRows.map(r=>[r.host,r]));
    const missingSites=valid.filter(i=>i.kind==='site'&&!byKey.has(i.normalized.type+'|'+i.normalized.dedup_key));
    const urlRows=missingSites.length?(await db.queryNative(`SELECT DISTINCT ON (md5(rtrim(url,'/'))) id,vendor_id,rtrim(url,'/') clean_url FROM assets
      WHERE type='web' AND md5(rtrim(url,'/'))=ANY($1::text[]) ORDER BY md5(rtrim(url,'/')),id`,
      [missingSites.map(i=>crypto.createHash('md5').update(i.normalized.url.replace(/\/+$/,'')).digest('hex'))])).rows:[];
    const byUrl=new Map(urlRows.map(r=>[r.clean_url,r]));
    const newItems=[];
    for(const item of valid){
      const n=item.normalized,existing=byKey.get(n.type+'|'+n.dedup_key)||(item.kind==='domain'?byHost.get(n.host):byUrl.get(n.url.replace(/\/+$/,'')));
      if(existing){item.asset_id=existing.id;if(existing.vendor_id&&existing.vendor_id!==input.vendor_id)item.status='linked_existing_other_vendor';}
      else newItems.push(item);
    }
    const rootNames=[...new Set(newItems.map(i=>i.normalized.domain).filter(Boolean))].sort();
    if(rootNames.length&&input.vendor_id!=null)await db.queryNative(`INSERT INTO scopes(domain,vendor_id)
      SELECT domain,$2 FROM unnest($1::text[]) domain ON CONFLICT(domain) DO NOTHING`,[rootNames,input.vendor_id]);
    const scopeRows=rootNames.length?(await db.queryNative('SELECT id,domain,vendor_id FROM scopes WHERE domain=ANY($1::text[])',[rootNames])).rows:[];
    const scopes=new Map(scopeRows.filter(s=>s.vendor_id===input.vendor_id).map(s=>[s.domain,s.id]));
    const encode=n=>{
      const out={...n,vendor_id:input.vendor_id,scope_id:scopes.get(n.domain)||null};
      for(const key of ['frameworks','cert','tags','extra','raw'])out[key]=out[key]==null?null:JSON.stringify(out[key]);
      return out;
    };
    if(newItems.length){
      newItems.sort((a,b)=>(a.normalized.type+'|'+a.normalized.dedup_key).localeCompare(b.normalized.type+'|'+b.normalized.dedup_key));
      const columns='type,dedup_key,host,domain,ip,port,protocol,url,title,status_code,body_size,server,frameworks,cname,cert,org,country,province,city,asn,icp,risk,tags,source,vendor_id,scope_id,first_seen,last_seen,extra,raw';
      const integers=new Set(['port','status_code','body_size']),bigints=new Set(['vendor_id','scope_id']);
      const schema=columns.split(',').map(name=>name+' '+(integers.has(name)?'integer':bigints.has(name)?'bigint':'text')).join(',');
      const inserted=(await db.queryNative(`INSERT INTO assets(${columns}) SELECT ${columns} FROM jsonb_to_recordset($1::jsonb) AS r(${schema})
        ON CONFLICT(type,dedup_key) DO NOTHING RETURNING id,type,dedup_key,vendor_id`,[JSON.stringify(newItems.map(i=>encode(i.normalized)))])).rows;
      const insertedMap=new Map(inserted.map(r=>[r.type+'|'+r.dedup_key,r]));
      for(const item of newItems){let row=insertedMap.get(item.normalized.type+'|'+item.normalized.dedup_key);
        if(!row)row=await db.prepare('SELECT id,vendor_id FROM assets WHERE type=? AND dedup_key=?').get(item.normalized.type,item.normalized.dedup_key);
        if(!row)throw new Error('asset_insert_not_confirmed');item.asset_id=row.id;
        if(row.vendor_id&&row.vendor_id!==input.vendor_id)item.status='linked_existing_other_vendor';
      }
      const observations=[...new Map(newItems.filter(i=>insertedMap.has(i.normalized.type+'|'+i.normalized.dedup_key)).map(i=>[i.asset_id,i])).values()].map(item=>{
        const n=item.normalized;
        return {asset_id:item.asset_id,observed_at:n.last_seen,content_hash:observationHash(buildObservationSnapshot(n)),title:n.title,status_code:n.status_code,
          body_size:n.body_size,ip:n.ip,port:n.port,protocol:n.protocol,server:n.server,risk:n.risk,frameworks:n.frameworks?JSON.stringify(n.frameworks):null,
          cname:n.cname,cert:n.cert?JSON.stringify(n.cert):null,tags:n.tags?JSON.stringify(n.tags):null,metadata:JSON.stringify(n.extra),raw:JSON.stringify(n.raw)};
      });
      if(observations.length)await db.queryNative(`INSERT INTO asset_observations(asset_id,source,observed_at,content_hash,title,status_code,body_size,ip,port,protocol,server,risk,frameworks,cname,cert,tags,metadata,raw)
        SELECT r.asset_id,'srcinfo',r.observed_at,r.content_hash,r.title,r.status_code,r.body_size,r.ip,r.port,r.protocol,r.server,r.risk,r.frameworks,r.cname,r.cert,r.tags,r.metadata,r.raw
        FROM jsonb_to_recordset($1::jsonb) AS r(asset_id bigint,observed_at text,content_hash text,title text,status_code integer,body_size integer,ip text,port integer,protocol text,server text,risk text,frameworks text,cname text,cert text,tags text,metadata text,raw text)`,[JSON.stringify(observations)]);
    }
    const sourceRows=[...new Map(items.filter(i=>i.asset_id&&i.status!=='linked_existing_other_vendor').map(i=>[i.asset_id,{asset_id:i.asset_id,metadata:JSON.stringify(i.provenance)}])).values()].sort((a,b)=>a.asset_id-b.asset_id);
    if(sourceRows.length)await db.queryNative(`INSERT INTO asset_sources(asset_id,source,first_seen,last_seen,metadata)
      SELECT asset_id,'srcinfo',$2,$2,metadata FROM jsonb_to_recordset($1::jsonb) AS r(asset_id bigint,metadata text)
      ON CONFLICT(asset_id,source) DO UPDATE SET last_seen=excluded.last_seen,metadata=excluded.metadata`,[JSON.stringify(sourceRows),observed]);
    const records=items.map(i=>({project_key:input.project_key,kind:i.kind,identity:i.identity,digest:i.digest,raw:JSON.stringify(i.row),asset_id:i.asset_id,
      vendor_id:input.vendor_id,status:i.status,first_seen:observed,last_seen:observed}));
    await db.queryNative(`INSERT INTO bdziyi_source_records(project_key,kind,identity,digest,raw,asset_id,vendor_id,status,first_seen,last_seen)
      SELECT project_key,kind,identity,digest,raw,asset_id,vendor_id,status,first_seen,last_seen FROM jsonb_to_recordset($1::jsonb)
      AS r(project_key text,kind text,identity text,digest text,raw text,asset_id bigint,vendor_id bigint,status text,first_seen text,last_seen text)
      ON CONFLICT(project_key,kind,identity) DO UPDATE SET digest=excluded.digest,raw=excluded.raw,asset_id=excluded.asset_id,status=excluded.status,last_seen=excluded.last_seen`,[JSON.stringify(records)]);
    return [...receipts,...items.map(i=>({identity:i.identity,kind:i.kind,status:i.status,asset_id:i.asset_id,unchanged:false}))];
  });
}
async function probe(input){
  const origin=websiteOrigin(input.origin);if(!origin)return {error:'target_not_public'};
  const key=crypto.createHash('sha256').update(JSON.stringify([origin,input.vendor_id])).digest('hex');
  const result=await db.prepare(`SELECT snapshot,last_checked_at FROM website_watch_sites WHERE site_key=? AND snapshot IS NOT NULL`).get(key);
  if(result&&Date.now()-Date.parse(result.last_checked_at)<86400000)return {snapshot:parse(result.snapshot),reused_recent_check:true};
  try{return {snapshot:await probeWebsite(origin)};}catch(error){
    const message=String(error.message||'');return {error:['request_timeout','target_not_public'].includes(message)?message:/^[A-Z0-9_]{1,80}$/.test(error.code||'')?error.code:'request_failed'};
  }
}
async function saveProbe(input){
  const snapshot=input.snapshot;
  if(!snapshot)return {ok:true};
  const normalized=normalizeAsset({type:'web',url:input.origin,status_code:snapshot.status_code,title:snapshot.title,server:snapshot.server,
    ip:snapshot.ip,body_size:snapshot.sampled_bytes,frameworks:snapshot.fingerprints,source:'srcinfo-probe',last_seen:new Date().toISOString(),
    extra:{bdziyi_srcinfo:{project_name:input.project_name,provider_url:'https://bdziyi.com/srcinfo/#home',live_probe:true},content_type:snapshot.content_type,
      body_hash:snapshot.content_hash,javascript_urls:snapshot.scripts,redirect_location:snapshot.redirect}},'srcinfo-probe');
  return db.transaction(async()=>{
    const existing=await db.prepare('SELECT id,vendor_id FROM assets WHERE type=? AND dedup_key=?').get(normalized.type,normalized.dedup_key);
    if(existing?.vendor_id&&existing.vendor_id!==input.vendor_id)return {status:'existing_other_vendor'};
    let scopeId=null;
    if(normalized.domain){const scope=await db.prepare('SELECT id,vendor_id FROM scopes WHERE domain=?').get(normalized.domain);if(scope?.vendor_id===input.vendor_id)scopeId=scope.id;else if(!scope)scopeId=await ensureScope(normalized.domain,input.vendor_id);}
    const result=await upsertAsset(normalized,{vendorId:input.vendor_id,scopeId});return {status:'delivered',asset_id:result.id};
  });
}
async function action(input){
  if(input.action==='health')return {ok:(await db.prepare('SELECT 1 AS ok').get()).ok===1};
  if(input.action==='resolve')return resolveProject(input);
  if(input.action==='ingest')return ingestBulk(input);
  if(input.action==='probe')return probe(input);
  if(input.action==='save_probe')return saveProbe(input);
  if(input.action==='task')return upsertTask({source:'srcinfo',ext_id:'bdziyi-srcinfo-'+input.project_key,name:'BDZiyi SRC '+input.project_name,
    status:input.status||'running',found:input.found,progress:input.progress||0,raw:input.summary});
  if(input.action==='counts')return {records:await db.prepare('SELECT kind,status,count(*) n FROM bdziyi_source_records GROUP BY kind,status').all()};
  throw new Error('unsupported_operation');
}
const input=readline.createInterface({input:process.stdin,crlfDelay:Infinity});
let chain=Promise.resolve();const active=new Set();
input.on('line',line=>{
  const request=JSON.parse(line);
  const execute=async()=>{try{process.stdout.write(JSON.stringify({id:request.id,ok:true,result:await action(request)})+'\n');}
    catch(error){process.stdout.write(JSON.stringify({id:request.id,ok:false,error_type:error.name,code:error.code||'operation_failed'})+'\n');}};
  // Probe concurrency is bounded by the Python caller; other actions are serialized.
  if(request.action==='probe'||request.action==='ingest'){
    const task=execute();active.add(task);task.finally(()=>active.delete(task));
  }else chain=chain.then(execute,execute);
});
input.on('close',()=>{void chain.then(()=>Promise.allSettled([...active])).finally(()=>db.close());});
