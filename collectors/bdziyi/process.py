from pathlib import Path
from concurrent.futures import Future,ThreadPoolExecutor,as_completed
import collections,datetime,fcntl,hashlib,json,os,signal,sqlite3,subprocess,threading,time,urllib.error,urllib.parse,urllib.request
from scan import database,save_meta
from provider import TZ,digest
from policy import project_name,normalized_name,project_roots,allowed_url,origins_for,js_name,js_content_key

ROOT=Path(os.environ.get('BDZIYI_STATE_DIR','/data/bdziyi-watch'));GHOST=Path(os.environ.get('GHOST_DIR','/opt/ghost'));CODE=Path(__file__).resolve().parent
PROBE_CONCURRENCY=max(1,min(16,int(os.environ.get('BDZIYI_PROBE_CONCURRENCY','8'))))
STOP=threading.Event()
PROJECT_LOCK=threading.Lock();WORKING_PROJECTS=set()
def stamp():return datetime.datetime.now(TZ).isoformat()
def pipeline_ready(db):
    row=db.execute("SELECT value FROM meta WHERE key='scan_status'").fetchone()
    if db.execute("SELECT 1 FROM records WHERE ingest_status='pending' LIMIT 1").fetchone():return False
    if row and json.loads(row[0]).get('status')=='completed':return True
    # Expired catalog login must not freeze already delivered, scoped work.
    return bool(db.execute("SELECT 1 FROM web_queue q JOIN mappings m USING(project_key) WHERE q.status IN ('pending','ready_js','js_queued') AND m.status='ready' LIMIT 1").fetchone())
def ghost_db():
    db=sqlite3.connect('file:'+str(GHOST/'data/sessions.db')+'?mode=ro',uri=True,timeout=15);db.row_factory=sqlite3.Row;return db
def ghost_api(path,body=None):
    pid=subprocess.check_output(['systemctl','show','ghost-server','-p','MainPID','--value'],text=True).strip()
    env=dict(x.split('=',1) for x in Path('/proc',pid,'environ').read_bytes().decode().split('\0') if '=' in x)
    token=env.get('GHOST_AUTH_TOKEN') or (GHOST/'.ghost_auth_token').read_text().strip()
    req=urllib.request.Request('http://127.0.0.1:8099/ghostpanel'+path,data=json.dumps(body).encode() if body is not None else None,
        headers={'Authorization':'Bearer '+token,'Content-Type':'application/json'})
    try:
        with urllib.request.urlopen(req,timeout=30) as response:return json.load(response)
    except urllib.error.HTTPError as error:raise RuntimeError('ghost_http_'+str(error.code)) from None

class Worker:
    def __init__(self):
        self.lock=threading.Lock();self.pending={};self.serial=0
        self.process=subprocess.Popen(['docker','run','--rm','--name','assetx-bdziyi-bridge','--network','deploy_default',
            '--read-only','--tmpfs','/tmp:rw,noexec,nosuid,size=64m','--cap-drop','ALL','--security-opt','no-new-privileges',
            '--memory','512m','--cpus','1','--pids-limit','96','--env-file','/etc/assetx/assetx.env',
            '--env-file','/etc/assetx-postgres/assetx-postgres.env','-e','PGHOST=assetx-postgres','-e','PGUSER=assetx',
            '-e','PGDATABASE=assetx','-e','PG_POOL_MAX=4','-i','assetx-api:quality-20261108',
            'node','--import','tsx','--input-type=module','--eval',(CODE/'db-worker.mjs').read_text()],stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True,bufsize=1)
        self.thread=threading.Thread(target=self.read,daemon=True);self.thread.start()
    def read(self):
        try:
            for line in self.process.stdout:
                try:value=json.loads(line)
                except ValueError:continue
                with self.lock:future=self.pending.pop(value.get('id'),None)
                if future:
                    if value.get('ok'):future.set_result(value['result'])
                    else:future.set_exception(RuntimeError('x_database_'+str(value.get('code') or value.get('error_type'))))
        finally:
            with self.lock:pending=list(self.pending.values());self.pending.clear()
            for future in pending:future.set_exception(RuntimeError('x_database_worker_disconnected'))
    def call(self,action,**kwargs):
        with self.lock:
            self.serial+=1;number=self.serial;future=Future();self.pending[number]=future
            self.process.stdin.write(json.dumps({'id':number,'action':action,**kwargs},ensure_ascii=False)+'\n');self.process.stdin.flush()
        try:return future.result(timeout=180)
        except BaseException:
            with self.lock:self.pending.pop(number,None)
            raise
    def close(self):
        self.process.stdin.close()
        try:self.process.wait(timeout=30)
        except subprocess.TimeoutExpired:self.process.terminate()

def mapping(db,worker,key,project):
    row=db.execute('SELECT * FROM mappings WHERE project_key=?',(key,)).fetchone()
    roots=project_roots(project)
    if row and row['status'] in ['ready','paused','passive_only'] and json.loads(row['roots'])==roots:return dict(row)
    name=project_name(project);region='domestic' if project['provider_group']=='国内' else 'foreign'
    result=worker.call('resolve',name=name,region=region)

    with ghost_db() as conn:projects=[dict(p) for p in conn.execute('SELECT id,name,region,status FROM projects')]
    choices=[p for p in projects if p['name']==name and p['region']==region]
    if not choices:choices=[p for p in projects if normalized_name(p['name'])==normalized_name(name) and p['region']==region]
    if len(choices)>1 or result['status']!='ok':target=None
    elif choices:target=choices[0]
    else:target=ghost_api('/api/projects',{'name':name,'type':'src','region':region,'description':'BDZiyi SRC catalog: '+project['name'],'status':'active'})
    # Add missing ranges in a short SQLite transaction; never replace hand-maintained exclusions.
    conn=sqlite3.connect(GHOST/'data/sessions.db',timeout=30);conn.execute('PRAGMA foreign_keys=ON');conn.execute('PRAGMA busy_timeout=30000')
    try:
        conn.execute('BEGIN IMMEDIATE')
        conn.executemany('''INSERT INTO project_scopes(project_id,scope_type,value,note,created_at) VALUES(?,'root_domain',?,'BDZiyi SRC catalog range',?)
          ON CONFLICT(project_id,scope_type,value) DO NOTHING''',[(target['id'],root,stamp()) for root in roots] if target else []);conn.commit()
    finally:conn.close()
    db.execute('''INSERT INTO mappings VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(project_key) DO UPDATE SET vendor_id=excluded.vendor_id,
      ghost_project_id=excluded.ghost_project_id,ghost_project_name=excluded.ghost_project_name,vendor_name=excluded.vendor_name,
      roots=excluded.roots,status=excluded.status,error=excluded.error''',(key,result['vendor_id'],target['id'] if target else None,target['name'] if target else None,result['vendor_name'],json.dumps(roots),
        'passive_only' if target is None else 'ready' if target['status']=='active' else 'paused',''));db.commit()
    return dict(db.execute('SELECT * FROM mappings WHERE project_key=?',(key,)).fetchone())

def exclusions(project_id):
    with ghost_db() as db:return [r[0] for r in db.execute("SELECT value FROM project_scopes WHERE project_id=? AND scope_type='exclude'",(project_id,))]

def ingest_loop(worker):
    db=database();last_tasks={}
    try:
        while not STOP.is_set():
            with PROJECT_LOCK:
                clause=' AND r.project_key NOT IN ('+','.join('?' for _ in WORKING_PROJECTS)+')' if WORKING_PROJECTS else ''
                candidate=db.execute("SELECT r.project_key,p.document FROM records r JOIN projects p ON p.key=r.project_key WHERE r.ingest_status='pending'"+clause+" ORDER BY r.project_key LIMIT 1",tuple(WORKING_PROJECTS)).fetchone()
                if candidate:WORKING_PROJECTS.add(candidate['project_key'])
            if not candidate:STOP.wait(3);continue
            key=candidate['project_key'];project=json.loads(candidate['document'])
            try:
                linked=mapping(db,worker,key,project);roots=json.loads(linked['roots']);excluded=exclusions(linked['ghost_project_id']) if linked['ghost_project_id'] else []
                rows=db.execute("SELECT * FROM records WHERE project_key=? AND ingest_status='pending' LIMIT 500",(key,)).fetchall()
                items=[];records={}
                for row in rows:
                    data=json.loads(row['document']);origins=origins_for(data,row['kind']);permitted=[url for url in origins if allowed_url(url,roots,excluded)]
                    items.append({'row':data,'identity':row['identity'],'kind':row['kind'],'digest':row['digest'],'allowed':bool(permitted)})
                    records[(row['kind'],row['identity'])]=(row,permitted)
                receipts=worker.call('ingest',project_key=key,project_name=linked['vendor_name'],vendor_id=linked['vendor_id'],items=items)
                for receipt in receipts:
                    row,origins=records[(receipt['kind'],receipt['identity'])]
                    db.execute('UPDATE records SET ingest_status=?,ingest_error=\'\' WHERE project_key=? AND kind=? AND identity=? AND digest=?',
                        (receipt['status'],key,receipt['kind'],receipt['identity'],row['digest']))
                    if receipt['status']=='delivered':
                        cutoff=(datetime.datetime.now(TZ)-datetime.timedelta(hours=24)).isoformat()
                        for origin in origins:db.execute('''INSERT INTO web_queue(project_key,origin) VALUES(?,?) ON CONFLICT(project_key,origin) DO UPDATE SET
                          status=CASE WHEN web_queue.status IN ('complete','probe_failed','js_failed') AND web_queue.checked_at<? AND ?=0 THEN 'pending' ELSE web_queue.status END''',
                          (key,origin,cutoff,1 if receipt.get('unchanged') else 0))
                db.commit()
                project_pending=bool(db.execute("SELECT 1 FROM records WHERE project_key=? AND ingest_status='pending' LIMIT 1",(key,)).fetchone())
                if not project_pending or time.time()-last_tasks.get(key,0)>30:
                    counts=dict(db.execute('SELECT ingest_status,count(*) FROM records WHERE project_key=? GROUP BY ingest_status',(key,)))
                    pending=counts.get('pending',0)
                    worker.call('task',project_key=key,project_name=linked['vendor_name'],found=sum(n for state,n in counts.items() if state.startswith('delivered') or state=='linked_existing_other_vendor'),status='running' if pending else 'done',
                        progress=0 if pending else 100,summary={'phase':'source_import','provider':'bdziyi-srcinfo','counts':counts,'active_probe_and_js_queued':True,
                          'delivery_status':'processing' if pending else 'delivered','delivery_expected':sum(counts.values()),
                          'delivery_accepted':sum(n for state,n in counts.items() if state.startswith('delivered') or state=='linked_existing_other_vendor'),
                          'delivery_skipped':counts.get('invalid_target',0),'delivery_rejected':0})
                    last_tasks[key]=time.time()
                save_meta(db,'processor_heartbeat',{'at':stamp(),'phase':'ingesting','last_project':linked['vendor_name']})
                old_error=db.execute("SELECT value FROM meta WHERE key='processor_error'").fetchone()
                if old_error and json.loads(old_error[0]).get('project')==project['name']:db.execute("DELETE FROM meta WHERE key='processor_error'");db.commit()
            except Exception as error:
                save_meta(db,'processor_error',{'at':stamp(),'project':project['name'],'error_type':str(error)[:160] if isinstance(error,RuntimeError) else type(error).__name__})
                STOP.wait(10)
            finally:
                with PROJECT_LOCK:WORKING_PROJECTS.discard(key)
    finally:db.close()

def probe_loop(worker):
    db=database()
    try:
        with ThreadPoolExecutor(max_workers=PROBE_CONCURRENCY) as pool:
            while not STOP.is_set():
                if not pipeline_ready(db):STOP.wait(3);continue
                cursor_row=db.execute("SELECT value FROM meta WHERE key='probe_project_cursor'").fetchone();cursor=json.loads(cursor_row[0]) if cursor_row else ''
                project=db.execute("SELECT q.project_key FROM web_queue q JOIN mappings m USING(project_key) WHERE q.status='pending' AND m.status='ready' AND q.project_key>? ORDER BY q.project_key LIMIT 1",(cursor,)).fetchone()
                if not project:project=db.execute("SELECT q.project_key FROM web_queue q JOIN mappings m USING(project_key) WHERE q.status='pending' AND m.status='ready' ORDER BY q.project_key LIMIT 1").fetchone()
                if not project:STOP.wait(3);continue
                save_meta(db,'probe_project_cursor',project['project_key'])
                rows=db.execute("SELECT q.*,m.vendor_id,m.vendor_name,m.ghost_project_id,m.roots FROM web_queue q JOIN mappings m USING(project_key) WHERE q.status='pending' AND q.project_key=? AND m.status='ready' LIMIT ?",(project['project_key'],PROBE_CONCURRENCY)).fetchall()
                if not rows:STOP.wait(3);continue
                with ghost_db() as conn:active_projects={row[0] for row in conn.execute("SELECT id FROM projects WHERE status='active'")}
                filtered=[]
                for row in rows:
                    if row['ghost_project_id'] not in active_projects or not allowed_url(row['origin'],json.loads(row['roots']),exclusions(row['ghost_project_id'])):
                        db.execute("UPDATE web_queue SET status='scope_or_project_paused' WHERE project_key=? AND origin=?",(row['project_key'],row['origin']))
                    else:filtered.append(row)
                db.commit();rows=filtered
                if not rows:continue
                futures={pool.submit(worker.call,'probe',origin=row['origin'],vendor_id=row['vendor_id']):dict(row) for row in rows}
                batch_error=False
                for future in as_completed(futures):
                    row=futures[future]
                    if STOP.is_set():break
                    try:
                        result=future.result();snapshot=result.get('snapshot');error=result.get('error','')
                        if snapshot:
                            outcome=worker.call('save_probe',project_name=row['vendor_name'],vendor_id=row['vendor_id'],origin=row['origin'],snapshot=snapshot)
                            html=bool(snapshot['status_code'] in range(200,400) and ('html' in snapshot.get('content_type','') or not snapshot.get('content_type')))
                            reliable=snapshot.get('body_readable') and not snapshot.get('truncated')
                            status='ready_js' if html and outcome.get('status')=='delivered' and (not reliable or js_content_key(snapshot)!=row['last_js_hash']) else 'complete'
                        else:status='probe_failed'
                        db.execute('UPDATE web_queue SET status=?,snapshot=?,error=?,checked_at=?,retries=retries+1 WHERE project_key=? AND origin=?',
                            (status,json.dumps(snapshot,ensure_ascii=False) if snapshot else None,error,stamp(),row['project_key'],row['origin']));db.commit()
                    except Exception as error:
                        batch_error=True
                        save_meta(db,'probe_error',{'at':stamp(),'error_type':str(error)[:160] if isinstance(error,RuntimeError) else type(error).__name__});STOP.wait(3)
                if not batch_error:db.execute("DELETE FROM meta WHERE key='probe_error'");db.commit()
                save_meta(db,'probe_heartbeat',{'at':stamp()})
    finally:db.close()

def dispatch_js(db):
    # Recover requests that crossed a client timeout using the exact deterministic name.
    for job in db.execute("SELECT * FROM js_queue WHERE status IN ('submitting','running','queued')").fetchall():
        with ghost_db() as conn:
            if job['ghost_run_id']:run=conn.execute('SELECT id,status FROM project_js_runs WHERE id=?',(job['ghost_run_id'],)).fetchone()
            else:run=conn.execute('SELECT id,status FROM project_js_runs WHERE project_id=? AND name=? ORDER BY id DESC LIMIT 1',(job['ghost_project_id'],job['id'])).fetchone()
        if run:
            db.execute('UPDATE js_queue SET status=?,ghost_run_id=?,updated_at=? WHERE id=?',(run['status'],run['id'],stamp(),job['id']))
            if run['status'] not in ['queued','running']:
                final='complete' if run['status']=='done' else 'js_failed'
                for seed in json.loads(job['seeds']):
                    row=db.execute('SELECT snapshot FROM web_queue WHERE project_key=? AND origin=?',(job['project_key'],seed)).fetchone()
                    content=js_content_key(json.loads(row['snapshot'])) if row and row['snapshot'] and final=='complete' else ''
                    db.execute('UPDATE web_queue SET status=?,last_js_hash=? WHERE project_key=? AND origin=? AND status=\'js_queued\'',(final,content,job['project_key'],seed))
        elif job['status']=='submitting':
            # Leave ambiguous submissions for review rather than risk duplicate target traffic.
            db.execute('UPDATE js_queue SET error=? WHERE id=?',('submission_uncertain_no_duplicate_sent',job['id']))
        db.commit()
    active_projects=[r[0] for r in db.execute("SELECT DISTINCT ghost_project_id FROM js_queue WHERE status IN ('submitting','running','queued')")]
    if len(active_projects)>=2:return
    health=ghost_api('/api/health')
    if health.get('collection_paused'):return
    other_projects=' AND m.ghost_project_id NOT IN ('+','.join('?' for _ in active_projects)+')' if active_projects else ''
    group=db.execute("SELECT q.project_key,m.* FROM web_queue q JOIN mappings m USING(project_key) WHERE q.status='ready_js' AND m.status='ready'"+other_projects+" ORDER BY q.checked_at LIMIT 1",active_projects).fetchone()
    if not group:return
    key=group['project_key'];seeds=[r[0] for r in db.execute("SELECT origin FROM web_queue WHERE project_key=? AND status='ready_js' ORDER BY origin LIMIT 20",(key,))]
    roots=json.loads(group['roots']);excluded=exclusions(group['ghost_project_id'])
    with ghost_db() as conn:project=conn.execute('SELECT status FROM projects WHERE id=?',(group['ghost_project_id'],)).fetchone()
    valid=[seed for seed in seeds if project and project[0]=='active' and allowed_url(seed,roots,excluded)]
    for seed in set(seeds)-set(valid):db.execute("UPDATE web_queue SET status='scope_or_project_paused' WHERE project_key=? AND origin=?",(key,seed))
    db.commit();seeds=valid
    if not seeds:return
    content=[(seed,dict(db.execute('SELECT snapshot,checked_at FROM web_queue WHERE project_key=? AND origin=?',(key,seed)).fetchone())) for seed in seeds]
    versions=[]
    for seed,record in content:
        snapshot=json.loads(record['snapshot'])
        versions.append((seed,js_content_key(snapshot),record['checked_at'] if snapshot.get('truncated') or not snapshot.get('body_readable') else ''))
    generation=digest(versions)
    name=js_name(key,seeds,generation)
    prior=db.execute('SELECT status FROM js_queue WHERE id=?',(name,)).fetchone()
    if prior:
        state='complete' if prior['status']=='done' else 'js_queued' if prior['status'] in ['queued','running','submitting'] else 'js_failed'
        db.executemany('UPDATE web_queue SET status=? WHERE project_key=? AND origin=?',[(state,key,seed) for seed in seeds]);db.commit();return
    db.execute("INSERT INTO js_queue(id,project_key,seeds,status,ghost_project_id,submitted_at,updated_at) VALUES(?,?,?,'submitting',?,?,?)",
        (name,key,json.dumps(seeds),group['ghost_project_id'],stamp(),stamp()))
    db.executemany("UPDATE web_queue SET status='js_queued' WHERE project_key=? AND origin=?",[(key,seed) for seed in seeds]);db.commit()
    body={'project_id':group['ghost_project_id'],'name':name,'async':True,'seeds':seeds,'max_depth':3,'max_pages':500,'max_body_mb':2,
        'concurrency':4,'timeout_sec':15,'hard_timeout_sec':600,'allow_external_js':True,'same_host_only':True,'follow_redirects':True,
        'follow_document_links':False,'follow_discovered':False,'discover_applications':True,'parse_api_docs':True,'fetch_source_maps':True,
        'use_ast':True,'ignore_query_params':True,'known_files':False,'cookie':'','headers':{}}
    try:
        result=ghost_api('/api/js-intel/run',body);run=result['run']
        db.execute('UPDATE js_queue SET status=?,ghost_run_id=?,updated_at=? WHERE id=?',(run['status'],run['id'],stamp(),name));db.commit()
    except Exception:
        db.execute('UPDATE js_queue SET error=? WHERE id=?',('submission_pending_recovery',name));db.commit()

def status_loop(worker,ingest_only=False):
    db=database()
    try:
        while not STOP.is_set():
            try:
                missing=db.execute('''SELECT p.key,p.document FROM projects p LEFT JOIN mappings m ON m.project_key=p.key
                  WHERE m.project_key IS NULL LIMIT 3''').fetchall()
                for source_project in missing:
                    with PROJECT_LOCK:
                        if source_project['key'] in WORKING_PROJECTS:continue
                        WORKING_PROJECTS.add(source_project['key'])
                    try:
                        mapping(db,worker,source_project['key'],json.loads(source_project['document']))
                    finally:
                        with PROJECT_LOCK:WORKING_PROJECTS.discard(source_project['key'])
                ready=pipeline_ready(db)
                if not ingest_only and ready:dispatch_js(db)
                scan_row=db.execute("SELECT value FROM meta WHERE key='scan_status'").fetchone()
                catalog_status=json.loads(scan_row[0]).get('status') if scan_row else 'unknown'
                status={'at':stamp(),'phase':('probe_js' if catalog_status=='completed' else 'cached_probe_js') if ready and not ingest_only else 'push_complete' if ready else 'pushing','catalog_status':catalog_status,'records':dict(db.execute('SELECT ingest_status,count(*) FROM records GROUP BY ingest_status')),
                    'probe':dict(db.execute('SELECT status,count(*) FROM web_queue GROUP BY status')),
                    'js':dict(db.execute('SELECT status,count(*) FROM js_queue GROUP BY status'))}
                save_meta(db,'processor_status',status);temporary=ROOT/'progress.next.json';temporary.write_text(json.dumps(status,ensure_ascii=False,indent=2));temporary.replace(ROOT/'progress.json')
                source_scan=db.execute("SELECT value FROM meta WHERE key='scan_status'").fetchone()
                if source_scan:
                    sweep=json.loads(source_scan[0]).get('sweep','unknown');counts=status['records'];total=sum(counts.values());pending=counts.get('pending',0)
                    accepted=sum(n for state,n in counts.items() if state.startswith('delivered') or state=='linked_existing_other_vendor')
                    worker.call('task',project_key='snapshot-'+hashlib.sha256(sweep.encode()).hexdigest()[:24],project_name='全部项目',
                      found=accepted,status='done' if ready else 'running',progress=int(100*(total-pending)/total) if total else 0,
                      summary={'phase':status['phase'],'provider':'bdziyi-srcinfo','counts':counts,'catalog_status':catalog_status,'delivery_status':'processing' if pending else 'delivered',
                        'delivery_expected':total,'delivery_accepted':accepted,'delivery_skipped':counts.get('invalid_target',0),'delivery_rejected':0})
                db.execute("DELETE FROM meta WHERE key='dispatcher_error'");db.commit()
            except Exception as error:save_meta(db,'dispatcher_error',{'at':stamp(),'error_type':str(error)[:160] if isinstance(error,RuntimeError) else type(error).__name__})
            STOP.wait(15)
    finally:db.close()

def main():
    os.umask(0o077);ROOT.mkdir(parents=True,exist_ok=True);lock=(ROOT/'process.lock').open('w');fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
    import sys
    ingest_only='--ingest-only' in sys.argv
    worker=Worker();threads=[threading.Thread(target=ingest_loop,args=(worker,)) for _ in range(4)]+[threading.Thread(target=status_loop,args=(worker,ingest_only))]
    if not ingest_only:threads.append(threading.Thread(target=probe_loop,args=(worker,)))
    for thread in threads:thread.start()
    try:
        while not STOP.wait(5):
            if worker.process.poll() is not None or any(not thread.is_alive() for thread in threads):raise RuntimeError('processor_child_stopped')
    finally:
        STOP.set()
        for thread in threads:thread.join(timeout=40)
        worker.close()
if __name__=='__main__':
    signal.signal(signal.SIGTERM,lambda *_:STOP.set());signal.signal(signal.SIGINT,lambda *_:STOP.set());main()
