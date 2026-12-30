import { createPrivateKey } from 'node:crypto';
import { normalizeAsset } from './normalize';
import { extractCloudCredentials } from './cloudCredentials';

export const RISK_POLICY_VERSION = 'evidence-20261011-r2';
const LEVELS = ['info', 'low', 'medium', 'high', 'critical'];
type Level = 'info' | 'low' | 'medium' | 'high' | 'critical';
type Finding = { rule_name?: string; matched_value?: string; metadata?: unknown };
export function riskObject(value: unknown): Record<string, any> {
  if (typeof value === 'string') { try { return riskObject(JSON.parse(value)); } catch { return {}; } }
  return value && typeof value === 'object' && !Array.isArray(value) ? value as Record<string, any> : {};
}
export function mergeReviewedRisk(previous: string, incoming: string, extra: unknown): string {
  const review = riskObject(extra).risk_review;
  if (review?.kind === 'manual' && LEVELS.includes(review.level)) return review.level;
  return LEVELS.indexOf(previous) > LEVELS.indexOf(incoming) ? previous : incoming;
}
function findingRisk(finding: Finding): { level: Level; reason: string } {
  const name = String(finding.rule_name || '').toLowerCase();
  const value = String(finding.matched_value || '').trim();
  const metadata = riskObject(finding.metadata);
  if (metadata.risk_confirmed === true || metadata.validation_status === 'confirmed') {
    return { level: 'high', reason: 'validated_finding' };
  }
  if (/-----BEGIN (?:RSA |EC |ENCRYPTED )?PRIVATE KEY-----/.test(value)) {
    try { createPrivateKey(value); return { level: 'high', reason: 'parseable_private_key' }; }
    catch { return { level: 'low', reason: 'private_key_marker_only' }; }
  }
  // An object-storage <Key> identifies an object path, not a credential.
  if (name === 'oskeys' || name === 'wecom key') return { level: 'info', reason: 'object_path_or_field_name' };
  if (name === 'cloud key') {
    return extractCloudCredentials(value).length>0
      ? { level: 'medium', reason: 'cloud_credential_value_candidate' }
      : { level: 'info', reason: 'credential_field_name_only' };
  }
  if (name === 'json web token') {
    const token = value.match(/\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b/)?.[0];
    if (!token) return { level: 'low', reason: 'token_pattern_only' };
    try {
      const payload = JSON.parse(Buffer.from(token.split('.')[1], 'base64url').toString());
      if (typeof payload.exp === 'number' && payload.exp < Date.now() / 1000) return { level: 'low', reason: 'expired_token_candidate' };
      return { level: 'medium', reason: 'unverified_token_candidate' };
    } catch { return { level: 'low', reason: 'token_pattern_only' }; }
  }
  if (/password field|sensitive field|authorization header/.test(name)) {
    const literal = value.match(/(?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key)\w*["']?\s*[:=]\s*["']([^"'\r\n]{8,})["']/i)?.[1];
    if (literal && !/^(?:Bearer\s*|https?:\/\/|YOUR[_ -]|REPLACE[_ -]|<|\*+$)/i.test(literal)) {
      return { level: 'medium', reason: 'unverified_credential_literal' };
    }
    return { level: 'low', reason: 'field_or_runtime_reference' };
  }
  if (/source map|internal ip|file\/dir path/.test(name)) return { level: 'low', reason: 'exposure_clue' };
  return { level: 'info', reason: 'fingerprint_or_inventory_match' };
}

/** Reclassify only stale Ghost JS risk whose latest reporter did not assert high risk. */
export function assessLegacyGhostRisk(asset: Record<string, any>, findings: Finding[]) {
  const extra = riskObject(asset.extra), raw = riskObject(asset.raw);
  if (asset.source !== 'ghost' || extra.collector !== 'ghost-jscrawl' || !['high','critical'].includes(asset.risk)) return null;
  if (extra.risk_review?.kind === 'manual') return null;
  const given = String(raw.risk || raw.severity || '').toLowerCase();
  if (given && given !== 'info') return null;
  // Missing evidence is not sufficient to downgrade an old risk label.
  if (!findings.length) return null;
  if (findings.some(finding => { const metadata = riskObject(finding.metadata); return metadata.risk_confirmed === true || metadata.validation_status === 'confirmed'; })) return null;
  let level: Level = 'info';
  const reasons = new Set<string>();
  for (const finding of findings) {
    const decision = findingRisk(finding);
    if (LEVELS.indexOf(decision.level) > LEVELS.indexOf(level)) level = decision.level;
    reasons.add(decision.reason);
  }
  if (LEVELS.indexOf(level) >= LEVELS.indexOf(asset.risk)) return null;
  return { level, previous_level: asset.risk, kind: 'automated_denoise', policy_version: RISK_POLICY_VERSION,
    basis: [...reasons].sort(), match_count: findings.length, confirmed_vulnerability: false };
}

const RESOURCE_FIELDS = new Set(['type','tags','source','host','title','domain','port','url','ip','protocol','server','frameworks','cert','cname','org','country','province','city','asn','icp','status_code','body_size','first_seen','last_seen']);
const LEGACY_HIGH_KEYWORD = /(secret|leak|vuln|takeover|exposed|backup|\.git|\.env|swagger|actuator|phpinfo|unauth|weak|default.?pass|api.?key|jwt|password|泄露|撞库)/i;
function containsPrivateKey(value: unknown): boolean {
  if(typeof value==='string'){
    if(!/-----BEGIN (?:RSA |EC |ENCRYPTED )?PRIVATE KEY-----/.test(value))return false;
    try { createPrivateKey(value.replace(/\\r\\n/g,'\r\n').replace(/\\n/g,'\n'));return true; } catch { return false; }
  }
  if(!value||typeof value!=='object')return false;
  return Object.values(value).some(containsPrivateKey);
}

/** Recover intact reporter metadata, then review narrowly identifiable legacy heuristics. */
export function assessRemainingLegacyRisk(asset: Record<string, any>, findings: Finding[]) {
  if(asset.source !== 'ghost'||!['high','critical'].includes(asset.risk))return null;
  const raw=riskObject(asset.raw),storedExtra=riskObject(asset.extra);
  const extra={...riskObject(raw.extra),...storedExtra};
  if(extra.risk_review?.kind==='manual'||extra.risk_confirmed===true||raw.risk_confirmed===true||raw.vulnerability_confirmed===true)return null;
  if(raw.truncated===true)return null;
  if(findings.some(finding=>{const metadata=riskObject(finding.metadata);return metadata.risk_confirmed===true||metadata.validation_status==='confirmed';}))return null;
  const reported=String(raw.risk||raw.severity||'').trim().toLowerCase();
  if(reported&&reported!=='info')return null;
  if(containsPrivateKey(raw))return null;
  // Do not treat missing finding rows as proof that a page is harmless.
  const recovered=assessLegacyGhostRisk({...asset,extra},findings);
  if(recovered)return {...recovered,basis:[...recovered.basis,'reporter_metadata_recovered']};
  const decision=(level:Level,basis:string[],count=findings.length)=>({level,previous_level:asset.risk,kind:'automated_denoise',policy_version:RISK_POLICY_VERSION,basis,match_count:count,confirmed_vulnerability:false});
  if(extra.collector==='ghost-jscrawl'){
    const status=Number(raw.status_code??asset.status_code);
    if(reported==='info'&&status>=200&&status<400&&!extra.fetch_error&&extra.hae_match_count===0&&extra.finding_count===0&&findings.length===0){
      const inferred=normalizeAsset({type:asset.type,host:asset.host,port:asset.port,title:asset.title,tags:asset.tags,source:'ghost'}).risk as Level;
      return decision(inferred,['reporter_explicitly_reports_no_findings','stale_high_risk_floor']);
    }
    return null;
  }
  if(asset.risk!=='high'||reported||findings.length||Object.keys(raw).some(key=>!RESOURCE_FIELDS.has(key)))return null;
  const tags=Array.isArray(raw.tags)?raw.tags.map(String):[];
  const title=String(raw.title||'');
  if(!LEGACY_HIGH_KEYWORD.test(tags.join(' ')+' '+title+' '+String(raw.source||'')))return null;
  if(['domain','subdomain'].includes(asset.type)&&tags.includes('0zone-email'))return decision('low',['email_related_domain_sighting','no_credential_payload','legacy_keyword_only']);
  const inferred=normalizeAsset({...raw,source:'ghost'}).risk as Level;
  if(['high','critical'].includes(inferred))return null;
  return decision(inferred,['resource_metadata_only','legacy_keyword_only']);
}
