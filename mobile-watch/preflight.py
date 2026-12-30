import importlib.util,json,pathlib,sys
root=pathlib.Path('/opt/assetx/mobile-watch');sys.path.insert(0,str(root));import watch
w=watch.Worker()
try:
 settings=w.call({'action':'settings'});vendors=w.call({'action':'vendors'});subjects=w.call({'action':'subjects'})
 selected=[v for v in vendors if v['id'] in settings['selected_vendor_ids']]
 assert len(selected)==len(settings['selected_vendor_ids'])>0 and settings['enabled']
 assert all(isinstance(s['name'],str) and isinstance(s['project_name'],str) for s in subjects)
 roots=w.call({'action':'roots','vendor_ids':settings['selected_vendor_ids']})
 fetch,error=watch.provider();assert callable(fetch) and callable(error)
 print(json.dumps({'preflight':'passed','selected_projects':len(selected),'company_evidence_rows':len(subjects),'selected_root_rows':len(roots),'provider_configured':True,'provider_api_calls':0},ensure_ascii=False))
finally:w.close()
