from pathlib import Path
import collections,datetime,fcntl,hashlib,json,os,signal,sqlite3,subprocess,time,urllib.request,urllib.error,yaml,select
from watch_policy import TZ,day,make_groups,sync_groups,query_group,adaptive_groups,normalized_company,next_page,reserve,reconcile,rows_of,provider_payload,page_digest,domain_company_query,primary_root,resolve_subjects,merge_subjects,scoped_subjects
from urllib.parse import urlsplit
CODE=Path(__file__).resolve().parent
ROOT=Path(os.environ.get('MOBILE_WATCH_STATE_DIR','/var/lib/assetx-mobile-watch'))
GHOST=Path(os.environ.get('GHOST_DIR','/opt/ghost'));BUDGET=250
stop=False
def save(state):
 state['updated_at']=datetime.datetime.now(TZ).isoformat();tmp=ROOT/'state.new';tmp.write_text(json.dumps(state,ensure_ascii=False,indent=2));tmp.chmod(0o600);tmp.replace(ROOT/'state.json')
class Worker:
 def __init__(self):
  previous=json.loads((ROOT/'state.json').read_text()) if (ROOT/'state.json').exists() else {}
  baseline=previous.get('recovered_runtime_at') or datetime.datetime.now(TZ).isoformat()
  self.process=subprocess.Popen(['docker','exec','-i','-e','MOBILE_WATCH_RECOVERY_BASELINE='+baseline,'assetx-api','node','--import','tsx','--input-type=module','--eval',(CODE/'db-worker.mjs').read_text()],stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True,bufsize=1)
 def call(self,payload):
  self.process.stdin.write(json.dumps(payload,ensure_ascii=False)+'\n');self.process.stdin.flush()
  if not select.select([self.process.stdout],[],[],90)[0]:raise RuntimeError('X database worker response timed out; cached page retained')
  line=self.process.stdout.readline()
  if not line:raise RuntimeError('X database worker disconnected; cached provider page preserved')
  response=json.loads(line)
  if not response.get('ok'):raise RuntimeError('X database operation failed: '+str(response.get('code') or response.get('error_type')))
  return response['result']
 def close(self):
  self.process.stdin.close()
  try:self.process.wait(timeout=15)
  except subprocess.TimeoutExpired:self.process.terminate()
def subjects(worker,state,fetch,provider_error,allowed_names,selected_vendors):
 ledger_path=ROOT/'subjects.json'
 ledger=json.loads(ledger_path.read_text())['projects'] if ledger_path.exists() else []
 db=sqlite3.connect('file:'+str(GHOST/'data/sessions.db')+'?mode=ro',uri=True);db.row_factory=sqlite3.Row
 try:
  records=[dict(r) for r in db.execute('SELECT id,name,status,region FROM projects')]
  by_name={r['name']:r['id'] for r in reversed(records) if r['region']=='domestic'}
  active={by_name.get(v['name'],-v['id']):v['name'] for v in selected_vendors}
  scopes=[dict(r) for r in db.execute("SELECT project_id,scope_type,value FROM project_scopes WHERE scope_type IN ('company','root_domain')")]
 finally:db.close()
 found={};by_project=collections.defaultdict(list)
 live=collections.defaultdict(list)
 for item in worker.call({'action':'subjects'}):live[item['project_name']].append(item)
 declared=collections.defaultdict(list);roots=collections.defaultdict(list);owned_roots=collections.defaultdict(set)
 for item in scopes:
  (declared if item['scope_type']=='company' else roots)[item['project_id']].append(item['value'])
 by_name={name:project_id for project_id,name in active.items()}
 for item in worker.call({'action':'roots','vendor_ids':[v['id'] for v in selected_vendors]}):
  if item['project_name'] in by_name:
   project_id=by_name[item['project_name']]
   roots[project_id].append(item['value'])
   owned_roots[project_id].add(item['value'].lower().lstrip('*.').rstrip('.'))
 seeded={p['project_id']:p for p in ledger};registry=state.setdefault('company_registry',{})
 state['active_domestic_projects']=len(active)
 pending=[]
 for project_id,project_name in active.items():
  entry=registry.setdefault(str(project_id),{});values=[]
  values.extend({'name':name,'evidence_url':'','basis':'current_project_company_scope'} for name in declared[project_id])
  if not declared[project_id]:
   values.extend(live[project_name]);values.extend(s for s in seeded.get(project_id,{}).get('subjects',[]) if s.get('status')=='verified_company')
   values.extend(entry.get('subjects',[]))
   values.extend(entry.get('excluded_subjects',[]))
  values=merge_subjects(values)
  root_values=sorted(set(roots[project_id]));fingerprint=hashlib.sha256(json.dumps(root_values,ensure_ascii=False).encode()).hexdigest()
  preferred=primary_root(project_name,root_values,values,entry.get('lookup_root',''))
  accepted=scoped_subjects(values,preferred)
  entry['excluded_subjects']=[s for s in values if s not in accepted];values=accepted
  checked=entry.get('checked_at')
  expired=checked and (datetime.datetime.now(TZ)-datetime.datetime.fromisoformat(checked)).total_seconds()>30*86400
  derived_roots={urlsplit(s.get('evidence_url') or '').hostname for s in values if s.get('basis')=='exact_domain_company_record'}
  due=not declared[project_id] and (not values or expired or derived_roots and preferred not in {(r[4:] if r.startswith('www.') else r) for r in derived_roots if r} and entry.get('lookup_root')!=preferred)
  # The registry is a set of companies, not a growing copy of previous snapshots.
  values=merge_subjects(values)
  if due and root_values:
   root=preferred
   for host in [root,'www.'+root]:
    if not reserve(state,min(BUDGET,state.get('provider_limit',BUDGET)),day()):pending.append(project_name);break
    state['network_queries']=state.get('network_queries',0)+1;state['domain_company_queries']=state.get('domain_company_queries',0)+1;save(state)
    worker.call({'action':'status','status':report(state)})
    response=fetch({'query':domain_company_query(host),'query_type':'domain','page':1,'cursor':None})
    if str(response.get('code')) not in ['0','200']:
     pending.append(project_name);entry['last_error']=provider_error(response);break
    entry.pop('last_error',None)
    entry['lookup_root']=root
    owners=[]
    for row in rows_of(response):
     domain=row.get('domain',row.get('name',''))
     if isinstance(domain,str) and domain.lower().rstrip('.')==host.lower():
      names=row.get('company') or []
      if isinstance(names,str):names=[names]
      owners.extend(n for n in names if isinstance(n,str) and n.strip())
    values.extend({'name':n,'evidence_url':'https://'+host,'basis':'exact_domain_company_record'} for n in owners)
    if owners:entry.pop('last_error',None);break
   values=merge_subjects(values)
   if values:entry.update(roots_fingerprint=fingerprint,subjects=values,checked_at=datetime.datetime.now(TZ).isoformat())
  elif values:entry.update(roots_fingerprint=fingerprint,subjects=values,checked_at=entry.get('checked_at') or datetime.datetime.now(TZ).isoformat())
  if not values:pending.append(project_name)
  entry['subjects']=values
  for item in values:
   if item.get('basis')=='exact_domain_company_record':
    host=urlsplit(item.get('evidence_url') or '').hostname or ''
    item['scope_owner_match']=(host[4:] if host.startswith('www.') else host) in owned_roots[project_id]
  by_project[project_id]=values
 state['pending_company_projects']=sorted(set(pending));state['active_domestic_projects']=len(active)
 state['domain_company_queries']=state.get('domain_company_queries',0)
 resolved,conflicts=resolve_subjects(by_project,active)
 state['pending_company_projects']=sorted(set(state['pending_company_projects']+conflicts))
 return resolved
def provider():
 cfg=yaml.safe_load((GHOST/'config.yaml').read_text()) or {}
 settings={**((cfg.get('sources') or {}).get('zerozone') or {}),**((cfg.get('engines') or {}).get('zerozone') or {}),**((cfg.get('sources') or {}).get('zerozone_mobile') or {})}
 key=next((k for k in (settings.get('keys') or [settings.get('key')]) if isinstance(k,str) and k),'')
 if not key:raise RuntimeError('Mobile provider credential is not configured')
 proxy=settings.get('proxy') or (cfg.get('runner') or {}).get('proxy')
 opener=urllib.request.build_opener(urllib.request.ProxyHandler({'https':proxy,'http':proxy} if proxy and proxy.startswith('http') else {}))
 def fetch(group):
  payload=provider_payload(group,key)
  req=urllib.request.Request('https://0.zone/api/data/',data=json.dumps(payload,ensure_ascii=False).encode(),headers={'Content-Type':'application/json'})
  try:
   with opener.open(req,timeout=60) as r:return json.load(r)
  except urllib.error.HTTPError as e:raise RuntimeError('Mobile provider HTTP '+str(e.code)) from None
  except Exception as e:raise RuntimeError('Mobile provider request failed: '+type(e).__name__) from None
 def error(response):return str(response.get('message',response.get('msg','Provider returned an error'))).replace(key,'[redacted]')[:300]
 return fetch,error
def report(state):
 groups=state.get('groups',[])
 fields=['status','budget_day','daily_used','daily_requests','provider_used','provider_limit','sweep_started_at','last_completed_at','inserted','known_skipped','unmatched','pages','last_error','updated_at']
 result={key:state.get(key) for key in fields}
 result.update(enabled=state.get('enabled',False),daily_budget=BUDGET,timezone='Asia/Shanghai',daily_time='08:10',
  total_companies=sum(len(g['subjects']) for g in groups),total_groups=len(groups),
  completed_groups=sum(bool(g.get('done')) for g in groups),pending_groups=sum(not g.get('done',False) for g in groups),
  query_mode='combined_exact_company_full_pagination',provider_incremental_filter=False,new_only_ingest=True,
  baseline_existing_assets_retained=True,network_queries=state.get('network_queries',0),
  active_domestic_projects=state.get('active_domestic_projects',0),pending_company_projects=state.get('pending_company_projects',[]),
  dynamic_company_registry=True,domain_company_queries=state.get('domain_company_queries',0))
 return result

def main():
 global stop
 os.umask(0o077);ROOT.mkdir(parents=True,exist_ok=True)
 lock=open(ROOT/'runner.lock','w');fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
 state=json.loads((ROOT/'state.json').read_text()) if (ROOT/'state.json').exists() else {}
 worker=Worker()
 def checkpoint():save(state);worker.call({'action':'status','status':report(state)})
 def terminate(signum,frame):
  global stop
  stop=True
 signal.signal(signal.SIGTERM,terminate);signal.signal(signal.SIGINT,terminate)
 try:
  if not state:
   previous=worker.call({'action':'previous_status'})
   state.update({k:previous[k] for k in ['last_completed_at','baseline_existing_assets_retained'] if k in previous})
   state['recovered_runtime_at']=datetime.datetime.now(TZ).isoformat()
  if state.get('budget_day')!=day():state.update(budget_day=day(),daily_used=0,daily_requests=0,provider_used=None,provider_limit=BUDGET)
  settings=worker.call({'action':'settings'});state['enabled']=settings['enabled']
  if not settings['enabled'] or not settings['selected_vendor_ids']:
   state['status']='disabled' if not settings['enabled'] else 'waiting_selection';checkpoint();return
  signature=hashlib.sha256(json.dumps(sorted(settings['selected_vendor_ids'])).encode()).hexdigest()
  same_selection=state.get('selection_signature')==signature
  if same_selection and state.get('last_run_day')==day() and state.get('status') in ['completed','partial']:
   checkpoint();return
  if same_selection and state.get('last_run_day')==day() and state.get('groups') and all(g.get('done') or g.get('blocked') for g in state['groups']):
   state['status']='partial' if state.get('pending_company_projects') else 'completed'
   state['last_completed_at']=state.get('last_completed_at') or datetime.datetime.now(TZ).isoformat();state.pop('last_error',None);checkpoint();return
  vendors=worker.call({'action':'vendors'});selected_vendors=[v for v in vendors if v['id'] in settings['selected_vendor_ids']]
  if len(selected_vendors)!=len(settings['selected_vendor_ids']):raise RuntimeError('Selected project no longer exists; review monitor settings')
  allowed_names={v['name'] for v in selected_vendors}
  if not same_selection:
   plans=state.setdefault('suspended_plans',{});previous=state.get('selection_signature')
   if previous and state.get('groups') and not all(g.get('done') or g.get('blocked') for g in state['groups']):
    plans[previous]={k:state.get(k) for k in ['groups','sweep_started_at','inserted','known_skipped','unmatched','pages']}
   resumed=plans.pop(signature,None)
   if resumed:state.update(resumed)
   else:state['groups']=[]
   state['selection_signature']=signature
  state['status']='running';state.pop('last_error',None);checkpoint()
  raw_fetch,provider_error=provider()
  def fetch(group):
   result=raw_fetch(group);reconcile(state,result,BUDGET);save(state);return result
  selected=subjects(worker,state,fetch,provider_error,allowed_names,selected_vendors)
  for group in state.get('groups',[]):
   cache=ROOT/(group['id']+'.page.json')
   if cache.exists() and json.loads(cache.read_text()).get('page_id')==group.get('last_committed_page'):cache.unlink()
  if not state.get('groups') or all(g.get('done') or g.get('blocked') for g in state['groups']):
   state.update(groups=adaptive_groups(selected,state.get('invalid_queries',[])),sweep_started_at=datetime.datetime.now(TZ).isoformat(),inserted=0,known_skipped=0,unmatched=0,pages=0)
  else:state['groups']=sync_groups(state['groups'],selected)
  state['last_run_day']=day();state['status']='running';checkpoint()
  for group in state['groups']:
   if group.get('done'):continue
   if group.get('blocked'):
    state['pending_company_projects']=sorted(set(state.get('pending_company_projects',[])+[s['project_name'] for s in group['subjects']]));continue
   while not stop:
    current=worker.call({'action':'settings'})
    if not current['enabled'] or sorted(current['selected_vendor_ids'])!=sorted(settings['selected_vendor_ids']):
     state['status']='disabled' if not current['enabled'] else 'interrupted';state['enabled']=current['enabled'];checkpoint();return
    cache=ROOT/(group['id']+'.page.json')
    page_id=hashlib.sha256(json.dumps([state['sweep_started_at'],group['id'],group.get('cursor'),group.get('page',1)],sort_keys=True).encode()).hexdigest()
    cached=json.loads(cache.read_text()) if cache.exists() else None
    if cached and cached['page_id']==group.get('last_committed_page'):cache.unlink();cached=None
    if cached and cached['page_id']!=page_id:raise RuntimeError('Cached provider page differs from cursor; page retained')
    if cached:data=cached['data']
    else:
     if not reserve(state,min(BUDGET,state.get('provider_limit',BUDGET))):state['status']='waiting_daily_quota';checkpoint();return
     state['network_queries']=state.get('network_queries',0)+1;checkpoint()
     data=fetch(group)
     if str(data.get('code')) not in ['0','200']:
      message=provider_error(data);state['last_error']=message
      quota=any(t in message.lower() for t in ['额度','积分','quota','次数','余额','耗尽','用尽','insufficient'])
      if not quota and any(t in message for t in ['搜索失败','不支持使用','参数不合法','参数是否合法']):
       invalid=state.setdefault('invalid_queries',[])
       if group['id'] not in invalid:invalid.append(group['id'])
       names=group['subjects'];location=state['groups'].index(group)
       if len(names)>1:
        middle=len(names)//2;children=[query_group(names[:middle]),query_group(names[middle:])]
       elif not group.get('contains_fallback'):children=[query_group(names,True)]
       else:children=[];group['blocked']=True
       if children:group['subjects']=[];group['done']=True;state['groups'][location+1:location+1]=children
       checkpoint();break
      state['status']='waiting_daily_quota' if quota else 'needs_attention';checkpoint();return
     rows_of(data)
     temp=cache.with_suffix('.new');temp.write_text(json.dumps({'page_id':page_id,'data':data},ensure_ascii=False));temp.chmod(0o600);temp.replace(cache)
    rows=rows_of(data);following=next_page(data,rows,group)
    current=worker.call({'action':'settings'})
    if not current['enabled'] or sorted(current['selected_vendor_ids'])!=sorted(settings['selected_vendor_ids']):
     state['status']='disabled' if not current['enabled'] else 'interrupted';state['enabled']=current['enabled'];checkpoint();return
    outcome=worker.call({'action':'ingest','rows':rows,'subjects':group['subjects'],'page_id':page_id})
    for key,value in [('inserted','inserted'),('known_skipped','known'),('unmatched','unmatched')]:state[key]=state.get(key,0)+outcome[value]
    state['pages']=state.get('pages',0)+1;state.pop('last_error',None)
    group['last_committed_page']=page_id
    group['received_rows']=group.get('received_rows',0)+len(rows)
    if rows:group.setdefault('page_digests',[]).append(page_digest(rows))
    if following:group.update(following)
    else:group['done']=True;group.pop('cursors',None)
    checkpoint();cache.unlink()
    if not following:break
    time.sleep(.65)
   if stop:state['status']='interrupted';checkpoint();return
  blocked=[s['project_name'] for g in state['groups'] if g.get('blocked') for s in g['subjects']]
  state['pending_company_projects']=sorted(set(state.get('pending_company_projects',[])+blocked))
  state['status']='partial' if state['pending_company_projects'] else 'completed'
  state['last_completed_at']=datetime.datetime.now(TZ).isoformat();checkpoint()
  print(json.dumps(report(state),ensure_ascii=False),flush=True)
 except Exception as error:
  state['status']='needs_attention';state['last_error']=str(error)[:300]
  try:checkpoint()
  except Exception:save(state)
  print(json.dumps({'status':state['status'],'reason':state['last_error']},ensure_ascii=False),flush=True);raise
 finally:worker.close();lock.close()
if __name__=='__main__':main()
