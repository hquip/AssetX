import datetime,hashlib,importlib.util,json,pathlib,tempfile,unittest
import watch_policy as p
import watch as w

SUBJECT={'name':'测试公司','project_name':'测试 SRC','project_id':1,'evidence_url':'https://example.test'}
class Policy(unittest.TestCase):
 def test_domain_company_query(self):
  self.assertEqual(p.domain_company_query('Example.COM.'),'domain==example.com')
  with self.assertRaises(ValueError):p.domain_company_query('example.com||company==other')
 def test_verified_subject_owner_keeps_precedence(self):
  companies={1:[{'name':'云公司','basis':'current_verified_membership'}],2:[{'name':'云公司','basis':'exact_domain_company_record'}]}
  rows,pending=p.resolve_subjects(companies,{1:'已核实项目',2:'新别名'})
  self.assertEqual([r['project_id'] for r in rows],[1]);self.assertEqual(pending,['新别名'])
 def test_equal_subject_owners_need_review(self):
  rows,pending=p.resolve_subjects({1:[{'name':'同公司'}],2:[{'name':'同公司'}]},{1:'A',2:'B'})
  self.assertEqual(rows,[]);self.assertEqual(pending,['A','B'])
 def test_explicit_scope_owner_breaks_derived_alias_tie(self):
  rows,pending=p.resolve_subjects({1:[{'name':'金融公司','basis':'exact_domain_company_record','scope_owner_match':True}],2:[{'name':'金融公司','basis':'exact_domain_company_record'}]},{1:'根域归属项目',2:'同名别名'})
  self.assertEqual(rows[0]['project_id'],1);self.assertEqual(pending,['同名别名'])
 def test_primary_root_stays_in_declared_scope(self):
  self.assertEqual(p.primary_root('快手',['kwaishop.com','kuaishou.com']),'kuaishou.com')
  self.assertEqual(p.primary_root('快手',['business.example']),'business.example')
  self.assertEqual(p.primary_root('天融信',['cd-topsec.com.cn','topsec.com.cn'],[], 'cd-topsec.com.cn'),'topsec.com.cn')
 def test_cached_domain_does_not_weaken_verified_membership(self):
  rows=p.merge_subjects([{'name':'公司','basis':'current_verified_membership','evidence_url':'https://official.test/policy'},{'name':'公司','basis':'exact_domain_company_record','evidence_url':'https://cloud.test'}])
  self.assertEqual(rows[0]['basis'],'current_verified_membership')
 def test_cloud_association_outside_primary_root_is_excluded(self):
  owner={'name':'教育公司','basis':'current_verified_membership','evidence_url':'https://school.test/policy'}
  cloud={'name':'腾讯云计算公司','basis':'exact_domain_company_record','evidence_url':'https://cloud.tencent.com'}
  self.assertEqual(p.scoped_subjects([owner,cloud],'school.test'),[owner])
  self.assertEqual(p.primary_root('教育项目',['cloud.tencent.com','school.test'],[owner,cloud]),'school.test')
 def test_changed_ownership_filter_retires_partial_query(self):
  a=dict(SUBJECT);b={**SUBJECT,'name':'云服务商','project_id':2}
  old=p.make_groups([a,b])[0];old.update(page=5,last_committed_page='retained-receipt')
  groups=p.sync_groups([old],[a]);active=[g for g in groups if not g.get('done')]
  self.assertEqual(len(active),1);self.assertNotIn('云服务商',active[0]['query'])
  self.assertEqual(groups[0]['last_committed_page'],'retained-receipt');self.assertEqual(groups[0]['superseded_reason'],'ownership_filter_changed')
 def test_completed_query_is_not_repeated_after_owner_filter_change(self):
  a=dict(SUBJECT);b={**SUBJECT,'name':'旧关联','project_id':2}
  old=p.make_groups([a,b])[0];old['done']=True
  self.assertTrue(all(g.get('done') for g in p.sync_groups([old],[a])))
 def test_bounded_queries(self):
  subjects=[{**SUBJECT,'name':str(i)+'测试公司股份有限公司'} for i in range(80)]
  groups=p.make_groups(subjects)
  self.assertEqual(sum(len(g['subjects']) for g in groups),80)
  self.assertTrue(all(len(g['query'].encode())<=500 and 'company===' in g['query'] for g in groups))
 def test_quota_boundary(self):
  state={}
  self.assertTrue(all(p.reserve(state,250,'2026-11-16') for _ in range(250)))
  self.assertFalse(p.reserve(state,250,'2026-11-16'))
  self.assertTrue(p.reserve(state,250,'2026-11-17'));self.assertEqual(state['daily_used'],1)
 def test_provider_budget(self):
  state={'budget_day':p.day(),'daily_used':3};p.reconcile(state,{'today_api_search_count':{'apk':'249/250'}})
  self.assertEqual(state['daily_used'],249)
  self.assertTrue(p.reserve(state,250,p.day()));self.assertFalse(p.reserve(state,250,p.day()))
 def test_page_fallback(self):
  rows=[{'id':i} for i in range(100)];g={'page':1,'paging_mode':'page'}
  following=p.next_page({'next':0,'total':200,'page':1},rows,g)
  self.assertEqual(following['page'],2)
  self.assertIsNone(p.next_page({'next':0,'total':200,'page':2},rows,{**g,'page':2,'received_rows':100}))
 def test_repeat_guard(self):
  rows=[{'id':1}]
  with self.assertRaises(ValueError):p.next_page({'total':2},rows,{'page_digests':[p.page_digest(rows)]})
 def test_empty_incomplete_guard(self):
  with self.assertRaises(ValueError):p.next_page({'total':200},[],{'paging_mode':'page','received_rows':100})
 def test_free_requests(self):self.assertEqual(p.provider_payload({'query':'company==="测试"','page':3,'paging_mode':'page'},'fixture-key')['zb_pay'],0)

class Flow(unittest.TestCase):
 def setUp(self):
  self.tmp=tempfile.TemporaryDirectory(prefix='mobile-watch-test-');self.old=(w.ROOT,w.Worker,w.subjects,w.provider,w.stop)
  w.ROOT=pathlib.Path(self.tmp.name);w.stop=False
  self.fetches=[];self.ingests=[];self.published=[]
  owner=self
  class Worker:
   def call(self,data):
    action=data['action']
    if action=='settings':return {'enabled':True,'selected_vendor_ids':[1]}
    if action=='vendors':return [{'id':1,'name':'测试 SRC'}]
    if action=='previous_status':return {'last_completed_at':'2026-11-04T00:39:33Z'}
    if action=='status':owner.published.append(data['status']);return {'ok':True}
    if action=='ingest':owner.ingests.append(data);return {'inserted':0,'known':1,'unmatched':0}
    raise AssertionError(action)
   def close(self):pass
  def fetch(group):self.fetches.append(dict(group));return {'code':0,'total':1,'data':[{'_id':'existing','company':['测试公司']}]}
  w.Worker=Worker;w.subjects=lambda *args:[dict(SUBJECT)]
  w.provider=lambda:(fetch,lambda data:'fixture error')
 def tearDown(self):w.ROOT,w.Worker,w.subjects,w.provider,w.stop=self.old;self.tmp.cleanup()
 def test_run_and_same_day_skip(self):
  w.main();w.main()
  self.assertEqual(len(self.fetches),1);self.assertEqual(len(self.ingests),1)
  state=json.loads((w.ROOT/'state.json').read_text());self.assertEqual(state['known_skipped'],1);self.assertEqual(state['status'],'completed')
 def test_cached_page_does_not_query_provider(self):
  group=p.make_groups([SUBJECT])[0];start='2026-11-16T00:00:00+08:00'
  state={'enabled':True,'selection_signature':hashlib.sha256(json.dumps([1]).encode()).hexdigest(),'last_run_day':p.day(),'budget_day':p.day(),'daily_used':1,'groups':[group],'status':'interrupted','sweep_started_at':start}
  (w.ROOT/'state.json').write_text(json.dumps(state))
  page=hashlib.sha256(json.dumps([start,group['id'],None,1],sort_keys=True).encode()).hexdigest()
  (w.ROOT/(group['id']+'.page.json')).write_text(json.dumps({'page_id':page,'data':{'code':0,'total':1,'data':[{'_id':'known'}]}}))
  w.main();self.assertEqual(len(self.fetches),0);self.assertEqual(len(self.ingests),1)
 def test_same_day_completed_cursor_recovers_status(self):
  group=p.make_groups([SUBJECT])[0];group['done']=True
  state={'selection_signature':hashlib.sha256(json.dumps([1]).encode()).hexdigest(),'last_run_day':p.day(),'budget_day':p.day(),'groups':[group],'status':'needs_attention'}
  (w.ROOT/'state.json').write_text(json.dumps(state));w.main()
  self.assertFalse(self.fetches);self.assertFalse(self.ingests)
  self.assertEqual(json.loads((w.ROOT/'state.json').read_text())['status'],'completed')
 def test_database_failure_replays_cached_page(self):
  base=w.Worker;failure=[True]
  class Failing(base):
   def call(self,data):
    if data['action']=='ingest' and failure[0]:failure[0]=False;raise RuntimeError('fixture database unavailable')
    return super().call(data)
  w.Worker=Failing
  with self.assertRaises(RuntimeError):w.main()
  self.assertEqual(len(list(w.ROOT.glob('*.page.json'))),1)
  w.main();self.assertEqual(len(self.fetches),1);self.assertEqual(len(self.ingests),1)
 def test_exhausted_daily_budget_never_queries_provider(self):
  state={'budget_day':p.day(),'daily_used':250,'daily_requests':250,'status':'interrupted'}
  (w.ROOT/'state.json').write_text(json.dumps(state));w.main()
  self.assertFalse(self.fetches);self.assertFalse(self.ingests)
  self.assertEqual(json.loads((w.ROOT/'state.json').read_text())['status'],'waiting_daily_quota')

if __name__=='__main__':unittest.main(verbosity=2)
