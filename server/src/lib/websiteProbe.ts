import crypto from 'node:crypto';
import dns from 'node:dns/promises';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import { scopeDomain } from './scopeDomain';

export const MAX_SAMPLE_BYTES = 2 * 1024 * 1024;
export type WebsiteSnapshot = {
  status_code: number; title: string; server: string; redirect: string;
  fingerprints: string[]; scripts: string[]; content_hash: string | null;
  raw_hash: string | null; sampled_bytes: number; truncated: boolean;
  content_type: string; body_readable: boolean; ip: string;
};
const hash = (value: string | Buffer) => crypto.createHash('sha256').update(value).digest('hex');

export function publicAddress(address: string): boolean {
  const value = address.replace(/^\[|\]$/g, '').toLowerCase();
  if (net.isIP(value) === 4) {
    const [a,b,c] = value.split('.').map(Number);
    return !(a===0 || a===10 || a===127 || a>=224 || a===169&&b===254 || a===172&&b>=16&&b<=31
      || a===192&&(b===168 || b===0&&(c===0||c===2)) || a===100&&b>=64&&b<=127
      || a===198&&(b===18||b===19||b===51&&c===100) || a===203&&b===0&&c===113);
  }
  // Permit only globally routed IPv6, including no IPv4-mapped or local transition addresses.
  return net.isIP(value)===6 && /^[23][0-9a-f]{3}:/.test(value)
    && !value.startsWith('2001:db8:') && !value.startsWith('2002:')
    && !value.startsWith('2001:0:') && !value.includes('.');
}

export function websiteOrigin(value: unknown): string | null {
  if (typeof value !== 'string' || value.length>4096 || /[\x00-\x20]/.test(value)) return null;
  try {
    const url = new URL(value);
    if (!['http:','https:'].includes(url.protocol) || url.username || url.password) return null;
    const host = url.hostname.replace(/^\[|\]$/g,'').toLowerCase();
    if (!host || host==='localhost' || /\.(localhost|local|internal|home|lan)$/.test(host)) return null;
    if (['web.archive.org','arquivo.pt','index.commoncrawl.org'].includes(host)) return null;
    if (net.isIP(host) && !publicAddress(host)) return null;
    if (!net.isIP(host) && !scopeDomain(host)) return null;
    if(url.hostname.endsWith('.'))url.hostname=url.hostname.slice(0,-1);
    return url.origin+'/';
  } catch { return null; }
}

export function normalizeWebsiteContent(text: string): string {
  // Strip comments in one forward pass, including malformed trailing comments.
  let content='',offset=0;
  while(offset<text.length) {
    const open=text.indexOf('<!--',offset);
    if(open<0){content+=text.slice(offset);break;}
    content+=text.slice(offset,open);
    const close=text.indexOf('-->',open+4);
    if(close<0)break;
    offset=close+3;
  }
  return content
    .replace(/\b(?:csrf(?:token)?|xsrf(?:token)?|request[_-]?id|trace[_-]?id|nonce)\b(["'\s:=]+)[A-Za-z0-9+/_=.-]{8,}/gi,'dynamic$1[VALUE]')
    .replace(/<(?:input|meta)\b[^>]{0,8192}>/gi,tag=>/\bname\s*=\s*["'](?:csrf[^"']*|_token|xsrf[^"']*)["']/i.test(tag)
      ?tag.replace(/\b(value|content)\s*=\s*(["'])[^"']*\2/gi,'$1="[VALUE]"'):tag)
    .replace(/\b20\d{2}[-/]\d{1,2}[-/]\d{1,2}[T\s]+\d{1,2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b/g,'[DATETIME]')
    .replace(/\b(?:timestamp|server[_-]?time|generated[_-]?at)(["'\s:=]+)\d{10,13}\b/gi,'time$1[VALUE]')
    .replace(/\s+/g,' ').trim();
}

export function snapshotFromResponse(origin: string, status: number, headers: http.IncomingHttpHeaders,
  body: Buffer, truncated: boolean, ip: string): WebsiteSnapshot {
  const contentType=String(headers['content-type']||'').toLowerCase();
  const encoded=Boolean(headers['content-encoding'] && headers['content-encoding']!=='identity');
  const textual=!encoded && (!contentType || /text\/|json|xml|javascript/.test(contentType));
  const charset=/charset\s*=\s*["']?([\w-]+)/.exec(contentType)?.[1]||'utf-8';
  let text='';
  if(textual){try{text=new TextDecoder(charset).decode(body);}catch{text=body.toString('utf8');}}
  const titleStart=/<title\b[^>]{0,1024}>/i.exec(text);
  const titleBody=titleStart?text.slice(titleStart.index+titleStart[0].length,titleStart.index+titleStart[0].length+8192):'';
  const title=(titleBody.split(/<\/title>/i)[0]||'')
    .replace(/<[^>]*>/g,' ').replace(/\s+/g,' ').trim().slice(0,2048);
  const scripts=new Set<string>();
  for (const match of text.matchAll(/<script\b[^>]{0,8192}?\bsrc\s*=\s*(?:"([^"\n]{1,4096})"|'([^'\n]{1,4096})'|([^\s>]{1,4096}))/gi)) {
    try { const url=new URL(match[1]||match[2]||match[3],origin);
      for(const key of ['_','ts','timestamp','cacheBust'])if(/^\d{10,13}$/.test(url.searchParams.get(key)||''))url.searchParams.delete(key);
      if (['http:','https:'].includes(url.protocol)) scripts.add(url.href.slice(0,4096)); } catch { /* invalid reference */ }
  }
  const fingerprints=new Set<string>();
  if (headers['x-powered-by']) fingerprints.add('X-Powered-By: '+String(headers['x-powered-by']).slice(0,256));
  const generator=/<meta\b[^>]{0,4096}name=["']generator["'][^>]{0,4096}content=["']([^"']{1,256})/i.exec(text)?.[1];
  if (generator) fingerprints.add('Generator: '+generator.slice(0,256));
  if (/wp-content\/|wp-includes\//i.test(text)) fingerprints.add('WordPress');
  if (/__NEXT_DATA__|\/_next\//.test(text)) fingerprints.add('Next.js');
  if (/__NUXT__|\/_nuxt\//.test(text)) fingerprints.add('Nuxt');
  let redirect='';
  if (status>=300 && status<400 && headers.location) {
    try { const destination=new URL(headers.location,origin); destination.username=''; destination.password=''; redirect=destination.href.slice(0,4096); } catch { /* invalid Location */ }
  }
  return {status_code:status,title,server:String(headers.server||'').slice(0,1024),redirect,
    fingerprints:[...fingerprints].sort(),scripts:[...scripts].sort(),
    content_hash:textual?hash(normalizeWebsiteContent(text)):null,raw_hash:textual?hash(body):null,
    sampled_bytes:body.length,truncated,content_type:contentType.split(';')[0].trim().slice(0,256),body_readable:textual,ip};
}

export type WebsiteDifference = {field: string; before: unknown; after: unknown};
export function websiteDifferences(previous: WebsiteSnapshot, current: WebsiteSnapshot): WebsiteDifference[] {
  const changes: WebsiteDifference[]=[];
  for (const field of ['status_code','title','server','redirect','content_type','fingerprints','scripts','content_hash'] as const) {
    if(['title','fingerprints','scripts','content_hash'].includes(field) && (!previous.body_readable||!current.body_readable||previous.truncated||current.truncated))continue;
    // Incomplete samples and non-text bodies cannot establish a reliable content difference.
    if (field==='content_hash' && (!previous.content_hash || !current.content_hash || previous.truncated || current.truncated)) continue;
    if (JSON.stringify(previous[field])!==JSON.stringify(current[field])) changes.push({field,before:previous[field],after:current[field]});
  }
  return changes;
}

export async function probeWebsite(origin: string, signal?: AbortSignal): Promise<WebsiteSnapshot> {
  if (websiteOrigin(origin)!==origin) throw new Error('target_not_public');
  const url=new URL(origin),hostname=url.hostname.replace(/^\[|\]$/g,'');
  let records:Array<{address:string;family:number}>;
  if(net.isIP(hostname)) records=[{address:hostname,family:net.isIP(hostname)}];
  else {
    let timer:ReturnType<typeof setTimeout>|undefined;
    try {records=await Promise.race([dns.lookup(hostname,{all:true}),new Promise<never>((_resolve,reject)=>{timer=setTimeout(()=>reject(new Error('request_timeout')),10000);})]);}
    finally {if(timer)clearTimeout(timer);}
  }
  if (!records.length || records.some(record=>!publicAddress(record.address))) throw new Error('target_not_public');
  const selected=records.find(record=>record.family===4)||records[0];
  return new Promise((resolve,reject)=>{
    let settled=false;
    const timeout=setTimeout(()=>{
      const error=new Error('request_timeout');
      // destroy() may be a no-op for an already closed ClientRequest. Always
      // settle our own promise, so a silent close cannot occupy a slot forever.
      done(error);request.destroy(error);
    },10_000);
    const done=(error?: Error,result?: WebsiteSnapshot)=>{
      if (settled) return; settled=true;clearTimeout(timeout);
      signal?.removeEventListener('abort',abort);
      if (error) reject(error); else resolve(result!);
    };
    const options:http.RequestOptions & {autoSelectFamily:boolean}={
      method:'GET',headers:{'User-Agent':'X-Website-Monitor/1.0','Accept':'text/html,application/json;q=0.8,*/*;q=0.1','Accept-Encoding':'identity'},
      autoSelectFamily:false,
      // Node installs socket error listeners after invoking lookup. Always yield
      // so an immediate ENETUNREACH is delivered through the request error handler.
      lookup:(_name,_options,callback)=>queueMicrotask(()=>callback(null,selected.address,selected.family)),
      agent:false,
    };
    const request=(url.protocol==='https:'?https:http).request(url,options,response=>{
      const chunks:Buffer[]=[];let bytes=0;
      response.on('data',(chunk:Buffer)=>{
        const remaining=MAX_SAMPLE_BYTES-bytes;
        if (remaining>0) {chunks.push(chunk.subarray(0,remaining));bytes+=Math.min(chunk.length,remaining);}
        if (chunk.length>remaining) {
          done(undefined,snapshotFromResponse(origin,response.statusCode||0,response.headers,Buffer.concat(chunks,bytes),true,selected.address));
          response.destroy();request.destroy();
        }
      });
      response.on('end',()=>done(undefined,snapshotFromResponse(origin,response.statusCode||0,response.headers,Buffer.concat(chunks,bytes),false,selected.address)));
      response.on('error',error=>done(error));
      response.on('aborted',()=>{if(!settled)done(new Error('response_aborted'));});
    });
    const abort=()=>{const error=new Error('monitor_stopped');done(error);request.destroy(error);};
    request.on('error',error=>done(error));
    signal?.addEventListener('abort',abort,{once:true});
    if (signal?.aborted) abort();
    request.end();
  });
}
