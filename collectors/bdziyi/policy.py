import datetime,hashlib,ipaddress,json,re,unicodedata,urllib.parse
from provider import TZ

def project_name(project):return re.sub(r'^(?:hackerone|bugcrowd)[-_]','',project['name'],flags=re.I).strip()
def normalized_name(name):
    text=unicodedata.normalize('NFKC',name).casefold().strip()
    text=re.sub(r'[（(][^）)]*[）)]\s*$','',text)
    text=re.sub(r'[-_\s]*src$','',text)
    return re.sub(r'\s+','',text)
def domain_name(value):
    text=str(value or '').strip().rstrip('.').lower()
    if not text or re.search(r'[\s/@:&#<>"\x27(){}=;\\]',text):return None
    try:
        ipaddress.ip_address(text);return None
    except ValueError:pass
    try:ascii=text.encode('idna').decode('ascii')
    except UnicodeError:return None
    parts=ascii.split('.')
    if len(parts)<2 or len(ascii)>253 or not re.search('[a-z]',parts[-1]):return None
    return ascii if all(re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?',p) for p in parts) else None
def project_roots(project):
    values=[]
    for raw in re.split(r'[,，;；\n]+',project.get('asset_value','')):
        raw=raw.strip()
        if raw.startswith('*.'):raw=raw[2:]
        if '://' in raw and urllib.parse.urlsplit(raw).path not in ['', '/']:continue
        host=urllib.parse.urlsplit(raw).hostname if '://' in raw else raw
        host=domain_name(host)
        if host and host not in ['com.cn','net.cn','org.cn','edu.cn','gov.cn','co.uk','org.uk','co.jp','com.au','co.in','com.hk']:values.append(host)
    return sorted(set(values))
def allowed_url(url,roots,exclusions=()):
    try:parsed=urllib.parse.urlsplit(url);host=domain_name(parsed.hostname)
    except ValueError:return False
    if not host or parsed.scheme not in ['http','https'] or parsed.username or parsed.password:return False
    if not any(host==root or host.endswith('.'+root) for root in roots):return False
    for excluded in exclusions:
        if excluded.startswith('re:'):
            try:
                if re.search(excluded[3:],url):return False
            except re.error:return False
        elif excluded.startswith('/'):
            if parsed.path.startswith(excluded):return False
        elif '://' in excluded:
            if url.startswith(excluded):return False
        else:
            domain=domain_name(excluded.removeprefix('*.'))
            if domain and (host==domain or host.endswith('.'+domain)):return False
    return True
def origins_for(row,kind):
    if kind=='domain':
        host=domain_name(row.get('domain'))
        return ['https://'+host+'/','http://'+host+'/'] if host else []
    try:
        raw=str(row.get('site','')).strip();raw=raw if '://' in raw else 'https://'+raw
        url=urllib.parse.urlsplit(raw);host=domain_name(url.hostname)
        if not host or url.scheme not in ['http','https'] or url.username or url.password:return []
        port=url.port
        netloc=host+(':'+str(port) if port and not (url.scheme=='http' and port==80 or url.scheme=='https' and port==443) else '')
        return [url.scheme+'://'+netloc+'/']
    except ValueError:return []
def timestamp(value):
    if not value:return None
    try:
        parsed=datetime.datetime.fromisoformat(str(value).replace('Z','+00:00'))
        return (parsed.replace(tzinfo=TZ) if parsed.tzinfo is None else parsed).astimezone(datetime.timezone.utc).isoformat()
    except ValueError:return None
def js_name(project_key,seeds,generation=''):return 'BDZiyi SRC JS '+hashlib.sha256(json.dumps([project_key,seeds,generation],sort_keys=True).encode()).hexdigest()[:24]
def js_content_key(snapshot):
    return hashlib.sha256(json.dumps({key:snapshot.get(key) for key in ['content_hash','scripts','title','status_code','content_type']},sort_keys=True).encode()).hexdigest()
