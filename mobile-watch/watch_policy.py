import datetime,hashlib,json,re,unicodedata
from urllib.parse import urlsplit
TZ=datetime.timezone(datetime.timedelta(hours=8))
def day(now=None):return (now or datetime.datetime.now(TZ)).astimezone(TZ).date().isoformat()
def normalized_company(value):return re.sub(r'\s','',unicodedata.normalize('NFKC',value)).lower()

def domain_company_query(host):
 host=host.lower().rstrip('.').encode('idna').decode('ascii')
 if not re.fullmatch(r'[a-z0-9.-]+',host):raise ValueError('Invalid domain company lookup target')
 return 'domain=='+host

PRIMARY_ROOTS={
 '阿里':['alibaba.com','alibaba-inc.com'],'快手':['kuaishou.com'],'BIGO':['bigo.tv','bigo.sg'],
 '微博':['weibo.com'],'携程':['ctrip.com'],'小米':['mi.com','xiaomi.com'],'小鹏':['xiaopeng.com'],
 '荣耀':['honor.com'],'滴滴出行':['didiglobal.com','xiaojukeji.com'],'老虎证券':['itiger.com'],
 '货讯通':['cargosmart.com'],'PayPal中国':['paypal.cn','gopay.com.cn'],
 '粉笔':['fenbi.com'],'优刻得':['ucloud.cn'],'ucloud':['ucloud.cn'],'理想':['lixiang.com'],'天融信':['topsec.com.cn']}
def subject_priority(item):
 basis=item.get('basis','current_verified_membership')
 return {'current_project_company_scope':3,'current_verified_membership':2}.get(basis,1.5 if item.get('scope_owner_match') else 1)
def merge_subjects(subjects):
 result={}
 for item in subjects:
  if not item.get('name'):continue
  key=normalized_company(item['name']);score=(subject_priority(item),bool(item.get('evidence_url')))
  if key not in result or score>(subject_priority(result[key]),bool(result[key].get('evidence_url'))):result[key]=dict(item)
 return list(result.values())
def evidence_host(item):
 host=(urlsplit(item.get('evidence_url') or '').hostname or '').lower()
 return host[4:] if host.startswith('www.') else host
def primary_root(project_name,roots,subjects=None,previous=''):
 choices=sorted({r.lower().lstrip('*.').rstrip('.') for r in roots})
 for root in PRIMARY_ROOTS.get(project_name,[]):
  if root in choices:return root
 for item in sorted(subjects or [],key=subject_priority,reverse=True):
  if subject_priority(item)<2:continue
  host=evidence_host(item)
  matching=[root for root in choices if host==root or host.endswith('.'+root)]
  if matching:return min(matching,key=lambda r:(r.count('.'),len(r),r))
 if previous in choices:return previous
 return choices[0] if choices else ''
def scoped_subjects(subjects,root):
 return [s for s in merge_subjects(subjects) if subject_priority(s)>=2 or evidence_host(s)==root]

def resolve_subjects(by_project,names):
 buckets={}
 for project_id,subjects in by_project.items():
  for item in subjects:
   name=str(item.get('name') or '').strip()
   if not name:continue
   basis=item.get('basis','current_verified_membership')
   priority=subject_priority(item)
   record={'name':name,'project_name':names[project_id],'project_id':project_id,'evidence_url':item.get('evidence_url'),'basis':basis}
   bucket=buckets.setdefault(normalized_company(name),{})
   if project_id not in bucket or priority>bucket[project_id][0]:bucket[project_id]=(priority,record)
 result=[];pending=set()
 for candidates in buckets.values():
  best=max(priority for priority,_ in candidates.values())
  winners=[record for priority,record in candidates.values() if priority==best]
  if len(winners)==1:
   result.append(winners[0]);pending.update(record['project_name'] for _,record in candidates.values() if record['project_id']!=winners[0]['project_id'])
  else:pending.update(record['project_name'] for _,record in candidates.values())
 return result,sorted(pending)
def make_groups(subjects):
 groups=[];current=[];query=''
 for subject in sorted(subjects,key=lambda s:normalized_company(s['name'])):
  clause='company==='+json.dumps(subject['name'],ensure_ascii=False)
  candidate=query+'||'+clause if query else clause
  if len(candidate.encode('utf-8'))>500:
   if not current:raise ValueError('Company query exceeds provider length')
   groups.append({'query':query,'subjects':current,'id':hashlib.sha256(query.encode()).hexdigest()[:16],'pagination_version':3,'paging_mode':'page'});current=[];query='';candidate=clause
  if len(candidate.encode('utf-8'))>500:raise ValueError('Company query exceeds provider length')
  current.append(subject);query=candidate
 if current:groups.append({'query':query,'subjects':current,'id':hashlib.sha256(query.encode()).hexdigest()[:16],'pagination_version':3,'paging_mode':'page'})
 return groups
def provider_usage(response):
 usage=response.get('today_api_search_count') or {}
 value=usage.get('apk',usage.get('app','')) if isinstance(usage,dict) else ''
 match=re.fullmatch(r'(\d+)/(\d+)',str(value))
 return (int(match[1]),int(match[2])) if match else None
def sync_groups(groups,subjects):
 current={(s['project_id'],normalized_company(s['name'])):s for s in subjects};covered=set()
 for group in groups:
  keys=[(s['project_id'],normalized_company(s['name'])) for s in group['subjects']]
  kept=[current[key] for key in keys if key in current]
  if len(kept)!=len(keys) and not group.get('done'):
   group['superseded_subjects']=group['subjects'];group['superseded_reason']='ownership_filter_changed';group['subjects']=[];group['done']=True
   continue
  group['subjects']=kept;covered.update(key for key in keys if key in current)
  if not group['subjects']:group['done']=True
 combined=groups+make_groups([s for key,s in current.items() if key not in covered]);result=[]
 for group in combined:
  if not group.get('done') and not group.get('blocked') and not group.get('last_committed_page') and not group.get('cursor') and len(group['query'].encode())>500:
   result.extend(make_groups(group['subjects']))
  else:result.append(group)
 return result
def query_group(subjects,contains=False):
 query='||'.join(('company=='+s['name']) if contains else 'company==='+json.dumps(s['name'],ensure_ascii=False) for s in subjects)
 return {'query':query,'subjects':subjects,'id':hashlib.sha256(query.encode()).hexdigest()[:16],'contains_fallback':contains,'pagination_version':3,'paging_mode':'page'}
def adaptive_groups(subjects,invalid):
 result=[]
 def expand(group):
  if group['id'] not in invalid:result.append(group);return
  names=group['subjects']
  if len(names)>1:
   middle=len(names)//2;expand(query_group(names[:middle]));expand(query_group(names[middle:]));return
  if not group.get('contains_fallback'):expand(query_group(names,True));return
  group['blocked']=True;result.append(group)
 for group in make_groups(subjects):expand(group)
 return result
def reserve(state,budget=250,today=None):
 today=today or day()
 if state.get('budget_day')!=today:state.update(budget_day=today,daily_used=0,daily_requests=0,provider_used=None)
 if state.get('daily_used',0)>=budget:return False
 state['daily_used']=state.get('daily_used',0)+1;state['daily_requests']=state.get('daily_requests',0)+1
 return True
def reconcile(state,response,budget=250):
 usage=provider_usage(response)
 if usage:
  state['provider_used']=usage[0];state['daily_used']=max(state['daily_used'],usage[0]);state['provider_limit']=min(budget,usage[1])
def rows_of(response):
 rows=response.get('data')
 if isinstance(rows,dict):rows=next((rows[key] for key in ['list','data','items','data_list'] if isinstance(rows.get(key),list)),None)
 if not isinstance(rows,list):raise ValueError('Provider response missing result list')
 return rows
def provider_payload(group,key):
 payload={'query':group['query'],'query_type':group.get('query_type','app'),'pagesize':100,'zone_key_id':key,'zb_pay':0}
 if payload['query_type']=='app' and group.get('paging_mode')=='scroll':payload['next']=group.get('cursor') or 0
 elif group.get('cursor') is not None and group.get('paging_mode')!='page':payload['next']=group['cursor']
 else:payload['page']=group.get('page',1)
 return payload

def page_digest(rows):return hashlib.sha256(json.dumps(rows,sort_keys=True,ensure_ascii=False).encode()).hexdigest()

def next_page(response,rows,group):
 if rows and page_digest(rows) in group.get('page_digests',[]):raise ValueError('Provider result page repeated; checkpoint retained')
 received=group.get('received_rows',0)+len(rows)
 total=response.get('total')
 if total is None and isinstance(response.get('data'),dict):total=response['data'].get('total')
 try:total=int(total) if total is not None else None
 except (TypeError,ValueError):total=None
 if not rows and total is not None and received<total:raise ValueError('Provider returned empty page before total; checkpoint retained')
 if group.get('paging_mode','page')=='page':
  if response.get('page') is not None and int(response['page'])!=group.get('page',1):raise ValueError('Provider returned a different page number')
  if total is not None and received>=total:return None
  if total is None and len(rows)<100:return None
  return {'page':group.get('page',1)+1,'cursor':None,'paging_mode':'page'}
 value=response.get('next',(response.get('data') or {}).get('next') if isinstance(response.get('data'),dict) else None)
 if value not in [None,0,-1,'','0','-1']:
  key=json.dumps(value,sort_keys=True)
  if key==json.dumps(group.get('cursor',0),sort_keys=True) or key in group.get('cursors',[]):raise ValueError('Provider cursor repeated; checkpoint retained')
  return {'cursor':value,'cursors':group.get('cursors',[])+[key]}
 if total is not None and received<total:raise ValueError('Provider cursor ended before total; checkpoint retained')
 return None
