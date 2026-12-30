from pathlib import Path
from concurrent.futures import ThreadPoolExecutor,as_completed
import collections,datetime,json,os,signal,sqlite3,time
try:import fcntl
except ImportError:fcntl=None
from provider import Provider,ProviderError,project_key,row_key,digest,TZ
from policy import project_roots

ROOT=Path(os.environ.get('BDZIYI_STATE_DIR','/data/bdziyi-watch'))
stop=False
def database():
    db=sqlite3.connect(ROOT/'state.db',timeout=30);db.row_factory=sqlite3.Row
    db.execute('PRAGMA journal_mode=WAL');db.execute('PRAGMA busy_timeout=30000')
    db.executescript('''CREATE TABLE IF NOT EXISTS projects(key TEXT PRIMARY KEY,document TEXT NOT NULL,last_seen TEXT NOT NULL);
      CREATE TABLE IF NOT EXISTS records(project_key TEXT NOT NULL,kind TEXT NOT NULL,identity TEXT NOT NULL,digest TEXT NOT NULL,document TEXT NOT NULL,
        first_seen TEXT NOT NULL,last_seen TEXT NOT NULL,ingest_status TEXT NOT NULL DEFAULT 'pending',ingest_error TEXT NOT NULL DEFAULT '',
        PRIMARY KEY(project_key,kind,identity));
      CREATE INDEX IF NOT EXISTS idx_bdziyi_pending ON records(ingest_status,project_key,kind);
      CREATE TABLE IF NOT EXISTS exports(project_key TEXT NOT NULL,kind TEXT NOT NULL,sweep TEXT NOT NULL,received INTEGER NOT NULL,
        status TEXT NOT NULL DEFAULT 'completed',error TEXT NOT NULL DEFAULT '',updated_at TEXT NOT NULL,PRIMARY KEY(project_key,kind));
      CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY,value TEXT NOT NULL);
      CREATE TABLE IF NOT EXISTS web_queue(project_key TEXT NOT NULL,origin TEXT NOT NULL,status TEXT NOT NULL DEFAULT 'pending',snapshot TEXT,
        error TEXT NOT NULL DEFAULT '',checked_at TEXT,retries INTEGER NOT NULL DEFAULT 0,PRIMARY KEY(project_key,origin));
      CREATE TABLE IF NOT EXISTS js_queue(id TEXT PRIMARY KEY,project_key TEXT NOT NULL,seeds TEXT NOT NULL,status TEXT NOT NULL DEFAULT 'pending',
        ghost_run_id INTEGER,ghost_project_id INTEGER,submitted_at TEXT,error TEXT NOT NULL DEFAULT '',updated_at TEXT NOT NULL);
      CREATE INDEX IF NOT EXISTS idx_bdziyi_web_pending ON web_queue(status,project_key);
      CREATE TABLE IF NOT EXISTS mappings(project_key TEXT PRIMARY KEY,vendor_id INTEGER,ghost_project_id INTEGER,ghost_project_name TEXT,vendor_name TEXT,
        roots TEXT NOT NULL DEFAULT '[]',status TEXT NOT NULL,error TEXT NOT NULL DEFAULT '');''')
    db.execute('BEGIN IMMEDIATE')
    try:
        if 'last_js_hash' not in {r[1] for r in db.execute('PRAGMA table_info(web_queue)')}:
            db.execute("ALTER TABLE web_queue ADD COLUMN last_js_hash TEXT NOT NULL DEFAULT ''")
        db.commit()
    except Exception:db.rollback();raise
    return db
def save_meta(db,key,value):
    db.execute('INSERT INTO meta VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value',(key,json.dumps(value,ensure_ascii=False)));db.commit()
def seed_catalog_scopes(db,projects,when):
    before=db.total_changes
    for project in projects:
        for root in project_roots(project):
            row={'domain':root,'record':[],'ips':[],'is_scope_seed':True}
            db.execute('''INSERT INTO records(project_key,kind,identity,digest,document,first_seen,last_seen) VALUES(?,'domain',?,?,?,?,?)
              ON CONFLICT(project_key,kind,identity) DO NOTHING''',(project_key(project),root,digest(row),json.dumps(row,ensure_ascii=False),when,when))
    added=db.total_changes-before;db.commit();return added
def scan():
    os.umask(0o077);ROOT.mkdir(exist_ok=True);ROOT.chmod(0o700)
    lock=(ROOT/'scan.lock').open('w');fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
    db=database();stamp=datetime.datetime.now(TZ).isoformat()
    previous=db.execute("SELECT value FROM meta WHERE key='scan_status'").fetchone()
    previous=json.loads(previous[0]) if previous else {}
    sweep=previous.get('sweep') if previous.get('status') in ['running','partial','needs_login','interrupted'] else stamp
    try:
        provider=Provider(ROOT);projects,counts=provider.catalog()
        for project in projects:db.execute('INSERT INTO projects VALUES(?,?,?) ON CONFLICT(key) DO UPDATE SET document=excluded.document,last_seen=excluded.last_seen',(project_key(project),json.dumps(project,ensure_ascii=False),stamp))
        db.commit();seed_catalog_scopes(db,projects,stamp)
        status={'status':'running','sweep':sweep,'started_at':stamp,'projects':len(projects),'groups':counts,'completed_exports':0,'failed_exports':0}
        save_meta(db,'scan_status',status)
        tasks=[]
        for project in projects:
            for kind in ['domain','site']:
                done=db.execute('SELECT 1 FROM exports WHERE project_key=? AND kind=? AND sweep=? AND status=\'completed\'',(project_key(project),kind,sweep)).fetchone()
                if done:status['completed_exports']+=1
                else:tasks.append((project,kind))
        # At most two read-only exports are requested at once.
        def fetch(task):
            project,kind=task
            try:rows,body=Provider(ROOT).export(project,kind);return project,kind,rows,body,None
            except Exception as error:return project,kind,None,None,str(error) if isinstance(error,ProviderError) else type(error).__name__
        with ThreadPoolExecutor(max_workers=2) as pool:
            remaining=iter(tasks);futures={}
            for task in [next(remaining,None),next(remaining,None)]:
                if task is not None:futures[pool.submit(fetch,task)]=task
            while futures:
                future=next(as_completed(futures))
                futures.pop(future)
                project,kind,rows,body,error=future.result();key=project_key(project);when=datetime.datetime.now(TZ).isoformat()
                if error:
                    status['failed_exports']+=1;state='failed';received=0
                else:
                    folder=ROOT/'exports';folder.mkdir(exist_ok=True)
                    target=folder/(key+'-'+kind+'.csv');temporary=target.with_suffix('.tmp');temporary.write_bytes(body);temporary.chmod(0o600);temporary.replace(target)
                    db.execute('BEGIN IMMEDIATE')
                    try:
                        for row in rows:
                            identity=row_key(row,kind)
                            if not identity:continue
                            db.execute('''INSERT INTO records(project_key,kind,identity,digest,document,first_seen,last_seen) VALUES(?,?,?,?,?,?,?)
                              ON CONFLICT(project_key,kind,identity) DO UPDATE SET last_seen=excluded.last_seen,
                              ingest_status=CASE WHEN records.digest<>excluded.digest THEN 'pending' ELSE records.ingest_status END,
                              digest=excluded.digest,document=excluded.document''',(key,kind,identity,digest(row),json.dumps(row,ensure_ascii=False),when,when))
                        db.commit()
                    except Exception:db.rollback();raise
                    status['completed_exports']+=1;state='completed';received=len(rows)
                db.execute('''INSERT INTO exports VALUES(?,?,?,?,?,?,?) ON CONFLICT(project_key,kind) DO UPDATE SET
                  sweep=excluded.sweep,received=excluded.received,status=excluded.status,error=excluded.error,updated_at=excluded.updated_at''',(key,kind,sweep,received,state,error or '',when));db.commit()
                status['updated_at']=when;save_meta(db,'scan_status',status)
                print(json.dumps({'project':project['name'],'kind':kind,'received':received,'status':state,'completed_exports':status['completed_exports'],'exports_total':len(projects)*2},ensure_ascii=True),flush=True)
                if stop:
                    for pending in futures:pending.cancel()
                    status['status']='interrupted';break
                task=next(remaining,None)
                if task is not None:futures[pool.submit(fetch,task)]=task
        status['status']='interrupted' if stop else 'partial' if status['failed_exports'] else 'completed';status['finished_at']=datetime.datetime.now(TZ).isoformat()
        status['unique_records']=dict(db.execute('SELECT kind,count(*) FROM records GROUP BY kind'))
        save_meta(db,'scan_status',status);print(json.dumps(status,ensure_ascii=True),flush=True)
    except Exception as error:
        message=str(error) if isinstance(error,ProviderError) else type(error).__name__
        save_meta(db,'scan_status',{'status':'needs_login' if 'login' in message else 'partial','sweep':sweep,'error':message,'updated_at':datetime.datetime.now(TZ).isoformat()})
        raise SystemExit('Source sync stopped: '+message)
    finally:db.close()
if __name__=='__main__':
    def halt(*_):
        global stop
        stop=True
    signal.signal(signal.SIGTERM,halt);signal.signal(signal.SIGINT,halt);scan()
