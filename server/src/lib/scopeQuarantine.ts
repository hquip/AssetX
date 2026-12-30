import { db } from '../db';
import { scopeDomain } from './scopeDomain';

/** Keep both the original scope and asset links so removing noise is reversible. */
export async function quarantineScopeNoise(apply=false) {
  const invalid=(await db.prepare('SELECT id,domain,vendor_id,created_at FROM scopes ORDER BY id').all()).filter(row=>!scopeDomain(row.domain));
  if(!apply)return {invalid_scopes:invalid.length,sample:invalid.slice(-15).map(row=>({id:row.id,domain:row.domain})),applied:false};
  await db.exec(`CREATE TABLE IF NOT EXISTS scope_noise_quarantine (
    scope_id BIGINT PRIMARY KEY,original_scope TEXT NOT NULL,reason TEXT NOT NULL,archived_at TEXT NOT NULL)`);
  await db.exec(`CREATE TABLE IF NOT EXISTS scope_noise_quarantine_links (
    scope_id BIGINT NOT NULL,asset_id BIGINT NOT NULL,original_domain TEXT,raw_md5 TEXT,
    archived_at TEXT NOT NULL,PRIMARY KEY(scope_id,asset_id))`);
  let scopes=0,assets=0;
  for(let offset=0;offset<invalid.length;offset+=100)await db.transaction(async()=>{
    const candidates=invalid.slice(offset,offset+100).map(row=>row.id);
    const current=(await db.queryNative('SELECT id,domain FROM scopes WHERE id=ANY($1::bigint[]) FOR UPDATE',[candidates])).rows.filter(row=>!scopeDomain(row.domain));
    if(!current.length)return;
    const ids=current.map(row=>row.id);
    const stamp=new Date().toISOString();
    await db.queryNative(`INSERT INTO scope_noise_quarantine(scope_id,original_scope,reason,archived_at)
      SELECT id,row_to_json(s)::text,'invalid_dns_scope',$2 FROM scopes s WHERE id=ANY($1::bigint[])
      ON CONFLICT(scope_id) DO NOTHING`,[ids,stamp]);
    const linked=(await db.queryNative('SELECT id,domain FROM assets WHERE scope_id=ANY($1::bigint[])',[ids])).rows;
    await db.queryNative(`INSERT INTO scope_noise_quarantine_links(scope_id,asset_id,original_domain,raw_md5,archived_at)
      SELECT scope_id,id,domain,md5(raw),$2 FROM assets WHERE scope_id=ANY($1::bigint[])
      ON CONFLICT(scope_id,asset_id) DO NOTHING`,[ids,stamp]);
    const invalidDomains=linked.filter(row=>!scopeDomain(row.domain)).map(row=>row.id);
    await db.queryNative(`UPDATE assets SET scope_id=NULL,domain=CASE WHEN id=ANY($2::bigint[]) THEN NULL ELSE domain END
      WHERE scope_id=ANY($1::bigint[])`,[ids,invalidDomains]);
    await db.queryNative('DELETE FROM scopes WHERE id=ANY($1::bigint[])',[ids]);
    assets+=linked.length;scopes+=current.length;
  });
  const integrity=await db.prepare(`SELECT count(*) n FROM scope_noise_quarantine_links q JOIN assets a ON a.id=q.asset_id
    WHERE md5(a.raw) IS DISTINCT FROM q.raw_md5`).get();
  if(integrity.n)throw new Error('Raw scope evidence checksum mismatch');
  const totals=await db.prepare(`SELECT (SELECT count(*) FROM scope_noise_quarantine) scopes,(SELECT count(*) FROM scope_noise_quarantine_links) links`).get();
  return {invalid_scopes:invalid.length,scopes_quarantined:scopes,asset_links_archived:assets,total_scopes_quarantined:totals.scopes,total_asset_links_archived:totals.links,raw_evidence_preserved:true,applied:true};
}
