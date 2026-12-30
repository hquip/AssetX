from pathlib import Path
import csv,datetime,hashlib,http.cookiejar,io,json,re,time,urllib.error,urllib.parse,urllib.request,os

BASE='https://bdziyi.com/srcinfo/'
TZ=datetime.timezone(datetime.timedelta(hours=8))
class ProviderError(RuntimeError):pass
class Provider:
    def __init__(self,root):
        self.root=Path(root)
        private=self.root/'cookie.private.json'
        if private.exists():self.cookie=json.loads(private.read_text(encoding='utf8'))['cookie']
        else:
            import yaml
            cfg=yaml.safe_load(Path(os.environ.get('GHOST_CONFIG','/opt/ghost/config.yaml')).read_text(encoding='utf8')) or {}
            self.cookie=str((cfg.get('sources',{}).get('bdziyi') or {}).get('cookie') or '')
        if not self.cookie:raise ProviderError('provider_login_required_cookie_missing')
        class ProviderOnly(urllib.request.HTTPRedirectHandler):
            def redirect_request(self,req,fp,code,msg,headers,newurl):
                if urllib.parse.urlsplit(newurl).scheme!='https' or urllib.parse.urlsplit(newurl).hostname!='bdziyi.com':raise ProviderError('provider_redirect_outside_host')
                return super().redirect_request(req,fp,code,msg,headers,newurl)
        self.opener=urllib.request.build_opener(ProviderOnly(),urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
    def get(self,path,params,accept='application/json'):
        assert path in ['info_api.php','get_info_assets.php']
        url=BASE+path+'?'+urllib.parse.urlencode(params)
        for attempt in range(3):
            request=urllib.request.Request(url,headers={'User-Agent':'Mozilla/5.0 X-SRC-Sync','Cookie':self.cookie,'Accept':accept,'Referer':BASE})
            try:
                with self.opener.open(request,timeout=60) as response:
                    body=response.read(128*1024*1024+1)
                    if len(body)>128*1024*1024:raise ProviderError('provider_export_exceeds_128MiB_use_pagination')
                    return body,dict(response.headers)
            except urllib.error.HTTPError as error:
                if error.code in [401,403]:raise ProviderError('provider_login_or_membership_required') from None
                if error.code not in [429,500,502,503,504]:raise ProviderError('provider_http_'+str(error.code)) from None
            except (urllib.error.URLError,TimeoutError):pass
            if attempt<2:time.sleep(min(20,2**attempt*3))
        raise ProviderError('provider_temporary_network_or_rate_limit')
    def json(self,path,params):
        body,_=self.get(path,params)
        try:value=json.loads(body)
        except (ValueError,UnicodeError):raise ProviderError('provider_non_json_response') from None
        if not isinstance(value,dict) or value.get('error'):raise ProviderError('provider_response_error')
        return value
    def catalog(self):
        member=self.json('info_api.php',{'action':'member_status'})
        if not member.get('logged_in') or not member.get('is_member'):raise ProviderError('provider_login_or_membership_required')
        projects=[];counts={}
        for group in ['国内','hackerone','bugcrowd']:
            page=1;received=0;seen=set();total=None
            while total is None or received<total:
                data=self.json('info_api.php',{'action':'assets','name':group,'page':page,'size':50})
                rows=data.get('items');total=int(data['total'])
                if not isinstance(rows,list) or not rows and received<total:raise ProviderError('provider_incomplete_project_pagination')
                for row in rows:
                    if not isinstance(row.get('asset_ref'),str) or not row.get('name'):raise ProviderError('provider_invalid_project')
                    identity=(row['name'],row.get('category'),row.get('asset_value'))
                    if identity in seen:raise ProviderError('provider_project_page_repeated_or_duplicate')
                    seen.add(identity);projects.append(dict(row,provider_group=group))
                received+=len(rows);page+=1
            counts[group]=received
        return projects,counts
    def export(self,project,kind):
        body,headers=self.get('get_info_assets.php',{'asset_ref':project['asset_ref'],'type':kind,'export':'csv'},'text/csv')
        if not any('text/csv' in v.lower() for k,v in headers.items() if k.lower()=='content-type'):raise ProviderError('provider_non_csv_export')
        try:rows=list(csv.DictReader(io.StringIO(body.decode('utf-8-sig'))))
        except (UnicodeError,csv.Error):raise ProviderError('provider_bad_csv_export') from None
        number=next((v for k,v in headers.items() if k.lower()=='x-export-count'),None)
        if number is None or int(number)!=len(rows):raise ProviderError('provider_export_count_mismatch')
        key='域名' if kind=='domain' else '站点'
        if rows and key not in rows[0]:raise ProviderError('provider_csv_columns_changed')
        converted=[]
        for row in rows:
            if kind=='domain':
                converted.append({'domain':row[key],'type':row.get('类型'),'record':split_values(row.get('解析记录')),
                    'ips':split_values(row.get('IP')),'first_seen_at':row.get('首次发现'),'last_changed_at':row.get('最近更新'),'last_change_summary':row.get('变化摘要')})
            else:
                converted.append({'site':row[key],'ip':row.get('IP'),'title':row.get('页面标题',row.get('标题','')),
                    'status':row.get('状态码',row.get('HTTP 状态',row.get('HTTP状态',row.get('状态','')))),
                    'finger':split_values(row.get('指纹',row.get('指纹信息',row.get('技术指纹','')))),
                    'first_seen_at':row.get('首次发现'),'last_changed_at':row.get('最近更新'),'last_change_summary':row.get('变化摘要')})
        return converted,body

def split_values(value):return [x.strip() for x in re.split(r'[、,;\n]+',str(value or '')) if x.strip()]
def project_key(project):return hashlib.sha256(json.dumps([project['provider_group'],project['name'],project.get('category','')],ensure_ascii=False).encode()).hexdigest()
def row_key(row,kind):
    raw=str(row.get('domain') if kind=='domain' else row.get('site') or '').strip()
    if kind=='domain':return raw.lower().rstrip('.')
    try:
        url=urllib.parse.urlsplit(raw)
        if url.scheme in ['http','https'] and url.netloc:
            return urllib.parse.urlunsplit((url.scheme.lower(),url.netloc.lower(),url.path if url.path!='/' else '',url.query,''))
    except ValueError:pass
    return raw.lower().rstrip('/')
def digest(value):return hashlib.sha256(json.dumps(value,ensure_ascii=False,sort_keys=True,separators=(',',':')).encode()).hexdigest()
