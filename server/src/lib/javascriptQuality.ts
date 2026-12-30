import crypto from 'node:crypto';

export function jsonRecord(value: unknown): Record<string, any> {
  if (typeof value === 'string') { try { return jsonRecord(JSON.parse(value)); } catch { return {}; } }
  return value && typeof value === 'object' && !Array.isArray(value) ? value as Record<string, any> : {};
}

const libraryFile = /^(?:jquery(?:[-.]\d+(?:\.\d+)*)?(?:\.min)?|bootstrap(?:\.bundle)?(?:\.min)?|moment(?:-with-locales)?(?:\.min)?|lodash(?:\.min)?|echarts(?:\.min)?|swiper(?:-bundle)?(?:\.min)?)\.m?js$/i;
const publicLibraries = new Set(['cdnjs.cloudflare.com','cdn.jsdelivr.net','unpkg.com','ajax.googleapis.com','code.jquery.com','maxcdn.bootstrapcdn.com','stackpath.bootstrapcdn.com']);

export function recursiveJavascriptPath(address: string): boolean {
  let parts: string[];
  try { parts = decodeURIComponent(new URL(address).pathname).split('/').filter(Boolean); } catch { return false; }
  for (let start=0; start+8<parts.length; start++) {
    if(new Set(parts.slice(start,start+8)).size<=2)return true;
  }
  for(let width=1;width*4<=parts.length;width++)for(let start=0;start+width*4<=parts.length;start++){
    if(parts.slice(start,start+width*4).every((part,index)=>part===parts[start+index%width]))return true;
  }
  return false;
}

export type JavascriptQualityContext = {url?: string|null; status_code?: number|null; extra?: unknown; raw?: unknown; source?: string};

export function javascriptNoiseReason(asset: JavascriptQualityContext,address: string,reported: unknown): string {
  if(recursiveJavascriptPath(address))return 'recursive_path';
  const record=jsonRecord(reported),extra=jsonRecord(asset.extra),raw=jsonRecord(asset.raw);
  const response=jsonRecord(extra.script_response);
  let own=false,responseOwn=false,parsed: URL;
  try{
    parsed=new URL(address);
    const origin=asset.url?new URL(asset.url):null;
    own=!!origin&&origin.href===parsed.href;
    responseOwn=typeof response.url==='string'&&new URL(response.url).href===parsed.href;
  }catch{return '';}
  const contentType=String(record.content_type??(responseOwn?response.content_type:undefined)??(own?extra.content_type??raw.content_type:'')??'').toLowerCase();
  if(record.body_is_html===true||(responseOwn&&response.body_is_html===true)||contentType.includes('html'))return 'html_response';
  const explicit=record.noise_reason??(responseOwn?response.noise_reason:undefined);
  if(['html_response','fetch_failed','recursive_path','non_javascript_response'].includes(String(explicit)))return String(explicit);
  const status=Number(record.fetch_status??(responseOwn?response.status:undefined)??(own?asset.status_code:undefined));
  const historical=record.historical===true||extra.historical===true||jsonRecord(extra.history).historical===true;
  if(!historical&&status>=400&&status<=599)return 'fetch_failed';
  if(own&&extra.fetch_error)return 'fetch_failed';
  if(/^(?:text\/css|image\/|font\/|audio\/|video\/|application\/pdf|application\/xml|text\/xml)/.test(contentType))return 'non_javascript_response';
  const credentials=Number(record.credential_count??(responseOwn?response.credential_count:0))||0;
  if(credentials>0)return '';
  const filename=parsed.pathname.split('/').pop()||'';
  const dependency=record.external_dependency===true||(responseOwn&&response.external_dependency===true);
  if(libraryFile.test(filename)&&(dependency||publicLibraries.has(parsed.hostname)))return 'third_party_library';
  if(libraryFile.test(filename)&&String(asset.source||'').toLowerCase()==='ghost')return 'generic_library';
  return '';
}

export function javascriptContentKey(vendorId: number|null|undefined,source: string,address: string,hash: string|null): string|null {
  if(!vendorId||!hash||!/^[a-f0-9]{32,128}$/i.test(hash)||/^0+$/.test(hash))return null;
  try{
    const u=new URL(address),directory=u.pathname.slice(0,u.pathname.lastIndexOf('/')+1);
    return crypto.createHash('sha256').update(JSON.stringify([vendorId,source,u.origin,directory,hash.toLowerCase()])).digest('hex');
  }catch{return null;}
}
