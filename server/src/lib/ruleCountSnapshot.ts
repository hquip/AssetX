import { db } from '../db';
import { JS_HOST_WHITESPACE } from './hostWhitespace';

export async function initRuleCountSnapshots(): Promise<void> {
  const table=await db.prepare("SELECT to_regclass('public.host_rule_count_state') name").get();
  if(table.name && (await db.prepare('SELECT version FROM host_rule_count_state WHERE id=1').get())?.version===1)return;
  await db.transaction(async()=>{
    await db.exec("SET LOCAL lock_timeout='3000'");
    await db.exec(`CREATE TABLE IF NOT EXISTS host_rule_count_state (
      id integer PRIMARY KEY CHECK(id=1),version integer NOT NULL DEFAULT 0,
      generation bigint NOT NULL DEFAULT 1,published_generation bigint NOT NULL DEFAULT 0,
      ready boolean NOT NULL DEFAULT false,as_of text,published_at text);
      INSERT INTO host_rule_count_state(id) VALUES(1) ON CONFLICT(id) DO NOTHING;
      CREATE TABLE IF NOT EXISTS host_rule_counts (
        host text COLLATE "C" PRIMARY KEY,c bigint NOT NULL CHECK(c>=0));`);
    await db.exec(`CREATE OR REPLACE FUNCTION assetx_mark_rule_counts_dirty() RETURNS trigger
      LANGUAGE plpgsql AS $body$
      BEGIN
        IF TG_OP='UPDATE' AND TG_TABLE_NAME='hae_rule_matches' THEN
          IF NOT EXISTS(SELECT 1 FROM new_rows n JOIN old_rows o USING(id)
            WHERE n.asset_id IS DISTINCT FROM o.asset_id OR n.host IS DISTINCT FROM o.host) THEN RETURN NULL; END IF;
        ELSIF TG_OP='UPDATE' AND TG_TABLE_NAME='assets' THEN
          IF NOT EXISTS(SELECT 1 FROM new_rows n JOIN old_rows o USING(id)
            WHERE n.host IS DISTINCT FROM o.host) THEN RETURN NULL; END IF;
        ELSIF TG_OP='INSERT' THEN
          IF NOT EXISTS(SELECT 1 FROM new_rows) THEN RETURN NULL; END IF;
        ELSIF TG_OP='DELETE' THEN
          IF NOT EXISTS(SELECT 1 FROM old_rows) THEN RETURN NULL; END IF;
        END IF;
        UPDATE public.host_rule_count_state SET generation=generation+1 WHERE id=1;
        RETURN NULL;
      END $body$;
      CREATE OR REPLACE TRIGGER assetx_rule_counts_insert AFTER INSERT ON hae_rule_matches
        REFERENCING NEW TABLE AS new_rows FOR EACH STATEMENT EXECUTE FUNCTION assetx_mark_rule_counts_dirty();
      CREATE OR REPLACE TRIGGER assetx_rule_counts_update AFTER UPDATE ON hae_rule_matches
        REFERENCING NEW TABLE AS new_rows OLD TABLE AS old_rows FOR EACH STATEMENT EXECUTE FUNCTION assetx_mark_rule_counts_dirty();
      CREATE OR REPLACE TRIGGER assetx_rule_counts_delete AFTER DELETE ON hae_rule_matches
        REFERENCING OLD TABLE AS old_rows FOR EACH STATEMENT EXECUTE FUNCTION assetx_mark_rule_counts_dirty();
      CREATE OR REPLACE TRIGGER assetx_rule_counts_parent AFTER UPDATE ON assets
        REFERENCING NEW TABLE AS new_rows OLD TABLE AS old_rows FOR EACH STATEMENT EXECUTE FUNCTION assetx_mark_rule_counts_dirty();
      CREATE OR REPLACE TRIGGER assetx_rule_counts_hide AFTER INSERT ON asset_quality_hidden
        REFERENCING NEW TABLE AS new_rows FOR EACH STATEMENT EXECUTE FUNCTION assetx_mark_rule_counts_dirty();
      CREATE OR REPLACE TRIGGER assetx_rule_counts_restore AFTER DELETE ON asset_quality_hidden
        REFERENCING OLD TABLE AS old_rows FOR EACH STATEMENT EXECUTE FUNCTION assetx_mark_rule_counts_dirty();
      UPDATE host_rule_count_state SET version=1 WHERE id=1;`);
  });
}

export async function ruleCountSnapshotInfo():Promise<{ready:boolean;as_of:string|null;published_at:string|null;pending:boolean}> {
  const state=await db.prepare('SELECT ready,as_of,published_at,generation>published_generation pending FROM host_rule_count_state WHERE id=1').get();
  return state||{ready:false,as_of:null,published_at:null,pending:true};
}

/** null means not initialized. Missing hosts in a ready snapshot have zero
 * matches as of its published timestamp; no raw match or credential is cached. */
export async function storedRuleMatchCounts(hosts:string[]):Promise<Map<string,number>|null> {
  const state=await ruleCountSnapshotInfo();
  if(!state.ready)return null;
  const rows=await db.prepare('SELECT host,c FROM host_rule_counts WHERE host IN (SELECT value FROM json_each(?))').all(JSON.stringify(hosts));
  const counts=new Map<string,number>();
  for(const row of rows){
    const key=String(row.host).toLowerCase();
    counts.set(key,(counts.get(key)||0)+Number(row.c));
  }
  return counts;
}

/** One SQL snapshot computes the exact previous host-assignment rule. Reads
 * continue using committed values while staging and publication run. */
export async function refreshRuleCountSnapshots(force=false):Promise<boolean> {
  return db.transaction(async()=>{
    if(!(await db.prepare('SELECT pg_try_advisory_xact_lock(174788,2) locked').get()).locked)return false;
    const state=await db.prepare('SELECT generation,published_generation,ready FROM host_rule_count_state WHERE id=1').get();
    if(!force&&state.ready&&Number(state.generation)===Number(state.published_generation))return false;
    await db.exec("SET LOCAL jit=off");await db.exec("SET LOCAL work_mem='256MB'");
    await db.exec('SET LOCAL enable_mergejoin=off');await db.exec('SET LOCAL enable_sort=off');
    await db.exec('SET LOCAL enable_nestloop=off');
    await db.exec('SET LOCAL enable_seqscan=off');await db.exec('SET LOCAL enable_bitmapscan=off');
    await db.exec("SET LOCAL statement_timeout='180000'");
    await db.exec('CREATE TEMP TABLE IF NOT EXISTS staged_host_rule_counts (host text COLLATE "C" PRIMARY KEY,c bigint NOT NULL) ON COMMIT DROP');
    await db.exec('TRUNCATE pg_temp.staged_host_rule_counts');
    const snapshot=await db.prepare(`WITH parents AS MATERIALIZED (
      SELECT a.id,CASE WHEN a.host IS NULL OR btrim(a.host,?)='' THEN NULL ELSE a.host END owner_host
      FROM assets_visible a
      ), inserted AS (
      INSERT INTO pg_temp.staged_host_rule_counts(host,c)
      SELECT owner COLLATE "C",COUNT(*) FROM (
        SELECT COALESCE(a.owner_host,m.host) AS owner
        FROM hae_rule_matches m LEFT JOIN parents a ON a.id=m.asset_id
      ) mapped WHERE owner IS NOT NULL AND octet_length(owner)<=2048
      GROUP BY owner COLLATE "C" RETURNING 1)
      SELECT statement_timestamp() as_of`).get(JS_HOST_WHITESPACE);
    const asOf=snapshot.as_of instanceof Date?snapshot.as_of.toISOString():String(snapshot.as_of);
    await db.exec(`INSERT INTO host_rule_counts(host,c)
      SELECT host,c FROM pg_temp.staged_host_rule_counts
      ON CONFLICT(host) DO UPDATE SET c=excluded.c WHERE host_rule_counts.c IS DISTINCT FROM excluded.c;
      DELETE FROM host_rule_counts old WHERE NOT EXISTS(SELECT 1 FROM pg_temp.staged_host_rule_counts fresh WHERE fresh.host=old.host);`);
    await db.prepare('UPDATE host_rule_count_state SET ready=true,published_generation=?,as_of=?,published_at=? WHERE id=1')
      .run(state.generation,asOf,new Date().toISOString());
    await db.prepare("SELECT pg_notify('assetx_changed','')").get();
    return true;
  });
}
