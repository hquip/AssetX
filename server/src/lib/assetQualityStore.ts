import { db } from '../db';

export async function recordQualitySkips(source: string, counts: Record<string,number>): Promise<void> {
  for(const [reason,count] of Object.entries(counts)) if(count>0)
    await db.prepare(`INSERT INTO asset_quality_ingest_counts(day,source,reason,c) VALUES(CURRENT_DATE,?,?,?)
      ON CONFLICT(day,source,reason) DO UPDATE SET c=asset_quality_ingest_counts.c+excluded.c`).run(source,reason,count);
}

export async function reviewAssetQuality(ids:number[],restore:boolean,actorId:number):Promise<number> {
  return db.transaction(async()=>{
    const changed=restore
      ? (await db.queryNative('DELETE FROM asset_quality_hidden WHERE asset_id=ANY($1::bigint[]) RETURNING asset_id id',[ids])).rows
      : (await db.queryNative(`INSERT INTO asset_quality_hidden(asset_id,reason)
          SELECT id,'manual_review' FROM assets WHERE id=ANY($1::bigint[])
          ON CONFLICT(asset_id) DO NOTHING RETURNING asset_id id`,[ids])).rows;
    if(restore && changed.length)await db.queryNative(`UPDATE assets SET is_quarantined=false,
      quarantine_reason='',quality_override=true WHERE id=ANY($1::bigint[])`,[changed.map(r=>r.id)]);
    if(changed.length)await db.queryNative(`INSERT INTO asset_quality_audit(asset_id,action,reason,actor_id)
      SELECT id,$2,$3,$4 FROM unnest($1::bigint[]) id`,[changed.map(r=>r.id),restore?'restore':'quarantine','admin_review',actorId]);
    return changed.length;
  });
}
