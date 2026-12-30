import type { FastifyInstance } from 'fastify';
import { db } from '../db';
import { javascriptContentKey, javascriptNoiseReason, jsonRecord } from './javascriptQuality';

export async function initJavascriptQuality(): Promise<void> {
  await db.exec(`ALTER TABLE asset_javascript
    ADD COLUMN IF NOT EXISTS noise_reason TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS canonical_id BIGINT,
    ADD COLUMN IF NOT EXISTS dedup_key TEXT,
    ADD COLUMN IF NOT EXISTS quality_base TEXT`);
  await db.exec(`CREATE TABLE IF NOT EXISTS javascript_quality_queue (
    javascript_id BIGINT PRIMARY KEY REFERENCES asset_javascript(id) ON DELETE CASCADE,
    generation BIGINT NOT NULL DEFAULT 1)`);
  await db.exec(`CREATE INDEX IF NOT EXISTS idx_js_quality_key ON asset_javascript(dedup_key,id)`);
  await db.exec(`CREATE INDEX IF NOT EXISTS idx_js_quality_visible ON asset_javascript
    (is_key DESC NULLS LAST,key_score DESC NULLS LAST,last_seen DESC NULLS LAST,id DESC NULLS LAST) WHERE noise_reason=''`);
}

export async function enqueueJavascriptQuality(id: number): Promise<void> {
  await db.prepare(`INSERT INTO javascript_quality_queue(javascript_id) VALUES(?)
    ON CONFLICT(javascript_id) DO UPDATE SET generation=javascript_quality_queue.generation+1`).run(id);
}

export async function drainJavascriptQuality(limit=200): Promise<{processed:number;groups:number}> {
  limit=Math.max(1,Math.min(2000,limit));
  return db.transaction(async()=>{
    const lock=await db.prepare(`SELECT pg_try_advisory_xact_lock(906102001) AS locked`).get();
    if(!lock?.locked)return {processed:0,groups:0};
    const rows=await db.prepare(`WITH candidates AS MATERIALIZED (
      SELECT javascript_id,generation FROM javascript_quality_queue ORDER BY javascript_id LIMIT ?
    ) SELECT j.*,q.generation,a.vendor_id,a.url asset_url,a.status_code,
      a.extra asset_extra,a.raw asset_raw FROM candidates q
      JOIN asset_javascript j ON j.id=q.javascript_id JOIN assets a ON a.id=j.asset_id
      ORDER BY q.javascript_id FOR UPDATE OF j SKIP LOCKED`).all(limit) as Array<Record<string,any>>;
    if(!rows.length)return {processed:0,groups:0};
    const keys=new Set<string>();
    const updates=rows.map(row=>{
      const metadata=jsonRecord(row.metadata),base=jsonRecord(row.quality_base);
      const reason=javascriptNoiseReason({url:row.asset_url,status_code:row.status_code,
        extra:row.asset_extra,raw:row.asset_raw,source:row.source},row.url,metadata.reported);
      const historical=jsonRecord(row.asset_extra).historical===true||jsonRecord(metadata.reported).historical===true;
      const key=reason?null:javascriptContentKey(row.vendor_id,row.source+(historical?'#history':''),row.url,row.content_hash);
      if(row.dedup_key)keys.add(row.dedup_key);if(key)keys.add(key);
      return {id:row.id,generation:row.generation,reason,key,base:{
        is_key:base.is_key??Boolean(row.is_key),key_score:base.key_score??Number(row.key_score),
        reasons:base.reasons??row.reasons,
      }};
    });
    await db.prepare(`WITH incoming AS (SELECT * FROM jsonb_to_recordset(?::jsonb)
      AS x(id bigint,reason text,key text,base jsonb))
      UPDATE asset_javascript j SET noise_reason=i.reason,canonical_id=NULL,dedup_key=i.key,
        quality_base=i.base::text,is_key=CASE WHEN i.reason='' AND (i.base->>'is_key')::boolean THEN 1 ELSE 0 END,
        key_score=CASE WHEN i.reason='' THEN (i.base->>'key_score')::integer ELSE 0 END
      FROM incoming i WHERE j.id=i.id`).run(JSON.stringify(updates));
    if(keys.size) {
      // Include vendor_id in the partition as a final scope boundary, even if
      // an administrator moved an asset after its stored content key was made.
      await db.prepare(`WITH available AS MATERIALIZED (
        SELECT j.id,j.dedup_key,a.vendor_id,COALESCE(j.quality_base,'{}')::jsonb base
        FROM asset_javascript j JOIN assets a ON a.id=j.asset_id
        WHERE j.dedup_key=ANY(?::text[]) AND j.noise_reason IN ('','duplicate_content')
        ORDER BY j.id FOR UPDATE OF j SKIP LOCKED
      ), ranked AS (
        SELECT *,min(id) OVER(PARTITION BY vendor_id,dedup_key) canonical FROM available
      ) UPDATE asset_javascript j SET
        noise_reason=CASE WHEN r.id=r.canonical THEN '' ELSE 'duplicate_content' END,
        canonical_id=CASE WHEN r.id=r.canonical THEN NULL ELSE r.canonical END,
        is_key=CASE WHEN r.id=r.canonical AND COALESCE((r.base->>'is_key')::boolean,false) THEN 1 ELSE 0 END,
        key_score=CASE WHEN r.id=r.canonical THEN COALESCE((r.base->>'key_score')::integer,0) ELSE 0 END
      FROM ranked r WHERE j.id=r.id AND (j.noise_reason,j.canonical_id,j.is_key,j.key_score) IS DISTINCT FROM
      (CASE WHEN r.id=r.canonical THEN '' ELSE 'duplicate_content' END,
       CASE WHEN r.id=r.canonical THEN NULL ELSE r.canonical END,
       CASE WHEN r.id=r.canonical AND COALESCE((r.base->>'is_key')::boolean,false) THEN 1 ELSE 0 END,
       CASE WHEN r.id=r.canonical THEN COALESCE((r.base->>'key_score')::integer,0) ELSE 0 END)
      `).run([...keys]);
    }
    await db.prepare(`DELETE FROM javascript_quality_queue q USING jsonb_to_recordset(?::jsonb)
      AS x(id bigint,generation bigint) WHERE q.javascript_id=x.id AND q.generation=x.generation`).run(JSON.stringify(updates));
    return {processed:rows.length,groups:keys.size};
  });
}

export function startJavascriptQualityWorker(app: FastifyInstance): void {
  let stopped=false,running:Promise<unknown>|null=null;
  const tick=()=>{
    if(stopped||running)return;
    running=drainJavascriptQuality().catch(error=>app.log.warn({code:String(error?.code||'quality_retry')},'JS quality update will retry')).finally(()=>{running=null;});
  };
  const timer=setInterval(tick,5000);timer.unref();
  app.addHook('onClose',async()=>{stopped=true;clearInterval(timer);if(running)await running;});
}
