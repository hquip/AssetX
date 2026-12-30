import crypto from 'node:crypto';
import { jsonRecord, recursiveJavascriptPath } from './javascriptQuality';

export type QualityAsset = { type?: string; url?: string | null; status_code?: unknown;
  risk?: string | null; extra?: unknown; raw?: unknown; content_type?: unknown };

export function assetNoiseReason(asset: QualityAsset): string {
  if (!asset.url || (asset.type && asset.type !== 'web')) return '';
  // Risk and credentials are evidence: never discard them based on path shape.
  if (asset.risk && asset.risk !== 'info') return '';
  const extra=jsonRecord(asset.extra), raw=jsonRecord(asset.raw);
  if (Number(extra.credential_count || raw.credential_count || 0)>0) return '';
  const status=Number(asset.status_code);
  if (status===401 || status===403) return '';
  let path: string;
  try { path=new URL(asset.url).pathname; } catch { return ''; }
  if (!path || path==='/') return '';
  if (recursiveJavascriptPath(asset.url)) return 'recursive_path';
  const contentType=String(extra.content_type || raw.content_type || asset.content_type || '').toLowerCase();
  if (status>=200 && status<300 && /\.(?:m?js|css)$/i.test(path) && contentType.includes('text/html'))
    return 'html_static_response';
  return '';
}

/** Only verified, equal content may collapse query variants. A new content hash
 * is a new version; unknown hashes, sourcemaps and business URLs keep identity. */
export function staticResourceKey(asset: QualityAsset, vendorId: number|null, source: string): string|null {
  if (!vendorId || !asset.url || assetNoiseReason(asset)) return null;
  if (asset.risk && asset.risk!=='info') return null;
  const extra=jsonRecord(asset.extra), raw=jsonRecord(asset.raw);
  if (Number(extra.credential_count || raw.credential_count || 0)>0) return null;
  const status=Number(asset.status_code);
  if (!Number.isFinite(status) || status<200 || status>=300) return null;
  let url: URL;
  try { url=new URL(asset.url); } catch { return null; }
  if (!/\.(?:m?js|css)$/i.test(url.pathname)) return null;
  const ct=String(extra.content_type || raw.content_type || asset.content_type || '').toLowerCase();
  if (!/(?:javascript|ecmascript|text\/css)/.test(ct)) return null;
  const hash=String(extra.content_hash || extra.sha256 || raw.content_hash || raw.sha256 || '');
  if (!/^[a-f0-9]{32,128}$/i.test(hash) || /^0+$/.test(hash)) return null;
  url.search=''; url.hash='';
  return crypto.createHash('sha1').update(JSON.stringify(['static-v1',vendorId,source,url.href,hash.toLowerCase()])).digest('hex');
}
