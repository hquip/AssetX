import crypto from 'node:crypto';
import { db } from '../db';
import { config } from '../config';
import type { NormalizedAsset } from './normalize';
import { javascriptNoiseReason } from './javascriptQuality';

const MAX_JSON_BYTES = 128 * 1024;
const MAX_URLS = 500;
const MAX_JAVASCRIPT = 500;
const MAX_FACTS = 256;
const MAX_DEPTH = 7;
const MAX_NODES = 5_000;

export type ObservationSnapshot = {
  title: string | null;
  status_code: number | null;
  body_size: number | null;
  ip: string | null;
  port: number | null;
  protocol: string | null;
  server: string | null;
  risk: string;
  frameworks: string[] | null;
  cname: string | null;
  cert: unknown;
  tags: string[] | null;
  metadata: unknown;
  raw: unknown;
};

export type ObservationChange = {
  field_name: string;
  old_value: unknown;
  new_value: unknown;
};

export type IntelligencePath = {
  url: string;
  path: string;
  query_string: string;
  status_code: number | null;
  title: string | null;
  body_size: number | null;
  risk: string;
  metadata: Record<string, unknown> | null;
};

export type ExternalUrl = {
  url: string;
  host: string;
  relation: 'same_domain' | 'external';
  metadata: Record<string, unknown> | null;
};

export type AssetFact = {
  category: 'service' | 'technology' | 'dns' | 'certificate';
  fact_key: string;
  fact_value: string;
  metadata: Record<string, unknown> | null;
};

export type AssetJavascript = {
	noise_reason?: string;
  url: string;
  host: string;
  file_name: string;
  kind: 'classic' | 'module' | 'unknown';
  is_key: boolean;
  key_score: number;
  reasons: string[];
  size: number | null;
  content_hash: string | null;
  sourcemap_url: string | null;
  endpoint_count: number | null;
  metadata: Record<string, unknown> | null;
};

export type ExtractedIntelligence = {
  paths: IntelligencePath[];
  externalUrls: ExternalUrl[];
  facts: AssetFact[];
  javascript: AssetJavascript[];
};

const CHANGE_FIELDS: Array<keyof ObservationSnapshot> = [
  'title',
  'status_code',
  'body_size',
  'ip',
  'port',
  'protocol',
  'server',
  'risk',
  'frameworks',
  'cname',
  'cert',
  'tags',
];

function clip(value: unknown, max: number): string {
  return String(value ?? '')
    .trim()
    .slice(0, max);
}

function boundedClone(value: unknown): unknown {
  let nodes = 0;
  const visit = (current: unknown, depth: number): unknown => {
    nodes += 1;
    if (nodes > MAX_NODES) return '[truncated]';
    if (current === null || current === undefined || typeof current === 'boolean')
      return current ?? null;
    if (typeof current === 'number') return Number.isFinite(current) ? current : String(current);
    if (typeof current === 'bigint') return current.toString();
    if (typeof current === 'string') return current.slice(0, 16_384);
    if (typeof current !== 'object') return String(current).slice(0, 16_384);
    if (depth >= MAX_DEPTH) return '[max-depth]';
    if (Array.isArray(current)) return current.slice(0, 256).map((item) => visit(item, depth + 1));
    const out: Record<string, unknown> = {};
    for (const [key, item] of Object.entries(current as Record<string, unknown>).slice(0, 256)) {
      out[key.slice(0, 256)] = visit(item, depth + 1);
      if (nodes > MAX_NODES) break;
    }
    return out;
  };
  return visit(value, 0);
}

function stableValue(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(stableValue);
  if (!value || typeof value !== 'object') return value;
  return Object.fromEntries(
    Object.entries(value as Record<string, unknown>)
      .sort(([left], [right]) => left.localeCompare(right))
      .map(([key, item]) => [key, stableValue(item)]),
  );
}

function stableJson(value: unknown): string {
  return JSON.stringify(stableValue(boundedClone(value)));
}

/** JSON encoding with bounded, valid output. Oversized values retain a searchable preview. */
export function toJsonText(value: unknown, maxBytes = MAX_JSON_BYTES): string | null {
  if (value === null || value === undefined) return null;
  let json: string;
  try {
    json = JSON.stringify(boundedClone(value));
  } catch {
    json = JSON.stringify(String(value));
  }
  if (Buffer.byteLength(json, 'utf8') <= maxBytes) return json;
  let previewLength = Math.max(0, Math.floor(maxBytes / 4));
  let truncated = JSON.stringify({ truncated: true, preview: json.slice(0, previewLength) });
  while (previewLength > 0 && Buffer.byteLength(truncated, 'utf8') > maxBytes) {
    previewLength = Math.floor(previewLength / 2);
    truncated = JSON.stringify({ truncated: true, preview: json.slice(0, previewLength) });
  }
  return truncated;
}

/** Unlike toJsonText, this represents null as the JSON token `null` for change records. */
export function toJsonValueText(value: unknown, maxBytes = 16_384): string {
  return toJsonText(value, maxBytes) ?? 'null';
}

export function buildObservationSnapshot(asset: NormalizedAsset): ObservationSnapshot {
  return {
    title: asset.title,
    status_code: asset.status_code,
    body_size: asset.body_size,
    ip: asset.ip,
    port: asset.port,
    protocol: asset.protocol,
    server: asset.server,
    risk: asset.risk,
    frameworks: normalizedList(asset.frameworks, 128),
    cname: asset.cname,
    cert: boundedClone(asset.cert),
    tags: normalizedList(asset.tags, 64),
    metadata: boundedClone(asset.extra),
    raw: boundedClone(asset.raw),
  };
}

export function observationHash(snapshot: ObservationSnapshot): string {
  const content = Object.fromEntries(CHANGE_FIELDS.map((field) => [field, snapshot[field]]));
  return crypto.createHash('sha256').update(stableJson(content)).digest('hex');
}

export function diffObservations(
  previous: ObservationSnapshot,
  current: ObservationSnapshot,
): ObservationChange[] {
  const changes: ObservationChange[] = [];
  for (const field of CHANGE_FIELDS) {
    if (stableJson(previous[field]) === stableJson(current[field])) continue;
    changes.push({ field_name: field, old_value: previous[field], new_value: current[field] });
  }
  return changes;
}

export function extractIntelligence(asset: NormalizedAsset): ExtractedIntelligence {
  const paths = new Map<string, IntelligencePath>();
  const externalUrls = new Map<string, ExternalUrl>();
  const facts = new Map<string, AssetFact>();
  const primaryUrl = normalizeHttpUrl(asset.url);

  const addPath = (value: string, primary = false) => {
    const url = normalizeHttpUrl(value);
    if (!url || paths.size >= MAX_URLS) return;
    try {
      const parsed = new URL(url);
      const host = parsed.hostname.toLowerCase();
      if (asset.host && host !== asset.host.toLowerCase()) return;
      const path = `${parsed.pathname || '/'}${parsed.search}`.slice(0, 4096);
      paths.set(url, {
        url,
        path,
        query_string: parsed.search.slice(1, 2048),
        status_code: primary ? asset.status_code : null,
        title: primary ? asset.title : null,
        body_size: primary ? asset.body_size : null,
        risk: primary ? asset.risk : 'info',
        metadata: { discovered_from: primary ? 'asset.url' : 'payload' },
      });
    } catch {
      /* normalized above */
    }
  };

  if (primaryUrl) addPath(primaryUrl, true);
  const discovered = collectUrls([asset.extra, asset.raw]);
  for (const value of discovered) {
    const url = normalizeHttpUrl(value);
    if (!url || url === primaryUrl) continue;
    try {
      const parsed = new URL(url);
      const host = parsed.hostname.toLowerCase();
      if (asset.host && host === asset.host.toLowerCase()) {
        addPath(url);
        continue;
      }
      if (externalUrls.size >= MAX_URLS) break;
      externalUrls.set(url, {
        url,
        host: host.slice(0, 512),
        relation: isSameDomain(host, asset.domain) ? 'same_domain' : 'external',
        metadata: { discovered_from: 'payload' },
      });
    } catch {
      /* normalized above */
    }
  }

  const addFact = (
    category: AssetFact['category'],
    factKey: unknown,
    factValue: unknown,
    metadata: Record<string, unknown> | null = null,
  ) => {
    if (
      facts.size >= MAX_FACTS ||
      factValue === null ||
      factValue === undefined ||
      factValue === ''
    )
      return;
    const fact_key = clip(factKey, 128).toLowerCase();
    const fact_value = factText(factValue);
    if (!fact_key || !fact_value) return;
    const key = `${category}\u0000${fact_key}\u0000${fact_value}`;
    facts.set(key, { category, fact_key, fact_value, metadata });
  };

  addFact('service', 'port', asset.port);
  addFact('service', 'protocol', asset.protocol);
  addFact('service', 'server', asset.server);
  for (const product of collectNamedValues(
    [asset.extra, asset.raw],
    new Set(['product', 'product_name']),
  )) {
    addFact('service', 'product', product);
  }
  for (const framework of normalizedList(asset.frameworks, 128) ?? []) {
    addFact('technology', 'framework', framework);
  }

  addFact('dns', 'cname', asset.cname);
  const dnsAliases = new Map<string, string>([
    ['a', 'a'],
    ['a_record', 'a'],
    ['a_records', 'a'],
    ['aaaa', 'aaaa'],
    ['aaaa_record', 'aaaa'],
    ['aaaa_records', 'aaaa'],
    ['cname', 'cname'],
    ['cname_record', 'cname'],
    ['mx', 'mx'],
    ['mx_record', 'mx'],
    ['mx_records', 'mx'],
    ['ns', 'ns'],
    ['ns_record', 'ns'],
    ['ns_records', 'ns'],
    ['txt', 'txt'],
    ['txt_record', 'txt'],
    ['txt_records', 'txt'],
  ]);
  for (const [key, value] of collectNamedEntries(
    [asset.extra, asset.raw],
    new Set(dnsAliases.keys()),
  )) {
    for (const item of scalarValues(value)) addFact('dns', dnsAliases.get(key) || key, item);
  }

  if (asset.cert !== null && asset.cert !== undefined) {
    if (typeof asset.cert !== 'object') addFact('certificate', 'certificate', asset.cert);
    else collectCertificateFacts(asset.cert, addFact);
  }

  return {
    paths: [...paths.values()],
    externalUrls: [...externalUrls.values()],
    facts: [...facts.values()],
    javascript: extractJavascript(asset),
  };
}

type JavascriptCandidate = AssetJavascript & {
  explicitly_key: boolean;
  has_sourcemap: boolean;
};

const JAVASCRIPT_CONTAINER_KEYS = new Set([
  'js',
  'javascript',
  'scripts',
  'js_files',
  'js_urls',
  'script_urls',
]);
const JAVASCRIPT_URL_KEYS = ['url', 'src', 'path'] as const;
const JAVASCRIPT_HASH_KEYS = ['sha256', 'sha1', 'md5', 'content_hash', 'hash'] as const;

/** Extracts only JavaScript metadata already present in the tool payload; it never fetches a URL. */
export function extractJavascript(asset: NormalizedAsset): AssetJavascript[] {
  const candidates = new Map<string, JavascriptCandidate>();
  const baseUrl = javascriptBaseUrl(asset.url, asset.host, asset.protocol);
  let nodes = 0;

  const add = (
    rawUrl: unknown,
    reported: Record<string, unknown> | null,
    discoveredFrom: string,
  ) => {
    if (candidates.size >= MAX_JAVASCRIPT && !candidates.has(String(rawUrl))) return;
    const url = normalizeJavascriptUrl(rawUrl, baseUrl);
    if (!url) return;

    const parsed = new URL(url);
    const fileName = javascriptFileName(parsed.pathname);
    const normalizedReported = reported ? normalizedObject(reported) : {};
    const hash = javascriptHash(normalizedReported);
    const size = boundedInteger(normalizedReported.size, Number.MAX_SAFE_INTEGER);
    const endpointCount = boundedInteger(
      normalizedReported.endpoint_count ?? normalizedReported.api_count,
      1_000_000_000,
    );
    const sourceMapValue = normalizedReported.sourcemap ?? normalizedReported.source_map;
    const sourceMapUrl =
      typeof sourceMapValue === 'string' ? normalizeHttpReference(sourceMapValue, url) : null;
    const explicitlyKey =
      truthyMarker(normalizedReported.is_key) || truthyMarker(normalizedReported.important);
    const reportedKind = clip(normalizedReported.kind ?? normalizedReported.type, 32).toLowerCase();
    const kind: AssetJavascript['kind'] =
      parsed.pathname.toLowerCase().endsWith('.mjs') ||
      reportedKind === 'module' ||
      truthyMarker(normalizedReported.module)
        ? 'module'
        : reportedKind === 'classic' || reportedKind === 'script'
          ? 'classic'
          : parsed.pathname.toLowerCase().endsWith('.js')
            ? 'classic'
            : 'unknown';

    const incoming: JavascriptCandidate = {
      url,
      host: parsed.hostname.toLowerCase().slice(0, 512),
      file_name: fileName,
      kind,
      is_key: false,
      key_score: 0,
      reasons: [],
      size,
      content_hash: hash.value,
      sourcemap_url: sourceMapUrl,
      endpoint_count: endpointCount,
      metadata: {
        discovered_from: discoveredFrom.slice(0, 512),
        ...(hash.algorithm ? { hash_algorithm: hash.algorithm } : {}),
        ...(reported ? { reported: boundedClone(reported) } : {}),
      },
      explicitly_key: explicitlyKey,
      has_sourcemap: Boolean(sourceMapValue),
      noise_reason: javascriptNoiseReason(asset,url,reported),
    };
    const previous = candidates.get(url);
    const merged = previous ? mergeJavascriptCandidate(previous, incoming) : incoming;
    Object.assign(merged, scoreJavascript(merged));
    if(merged.noise_reason){merged.is_key=false;merged.key_score=0;merged.reasons=[...merged.reasons,`filtered: ${merged.noise_reason}`];}
    candidates.set(url, merged);
  };

  const visit = (
    value: unknown,
    depth: number,
    inJavascriptContainer: boolean,
    location: string,
  ) => {
    nodes += 1;
    if (nodes > MAX_NODES || depth > MAX_DEPTH || candidates.size >= MAX_JAVASCRIPT) return;
    if (typeof value === 'string') {
      if (inJavascriptContainer) add(value, null, location);
      for (const match of value.match(/https?:\/\/[^\s"'<>\\]+/gi) ?? []) {
        add(match, null, `${location}:absolute-url`);
        if (candidates.size >= MAX_JAVASCRIPT) break;
      }
      return;
    }
    if (Array.isArray(value)) {
      for (const [index, item] of value.slice(0, 512).entries()) {
        visit(item, depth + 1, inJavascriptContainer, `${location}[${index}]`);
        if (candidates.size >= MAX_JAVASCRIPT) break;
      }
      return;
    }
    if (!value || typeof value !== 'object') return;

    const record = value as Record<string, unknown>;
    const normalized = normalizedObject(record);
    for (const key of JAVASCRIPT_URL_KEYS) {
      if (normalized[key] !== undefined) add(normalized[key], record, `${location}.${key}`);
    }
    for (const [rawKey, item] of Object.entries(record).slice(0, 512)) {
      const key = normalizePayloadKey(rawKey);
      const childLocation = `${location}.${rawKey.slice(0, 128)}`;
      const childJavascriptContainer = inJavascriptContainer || JAVASCRIPT_CONTAINER_KEYS.has(key);
      if (inJavascriptContainer && normalizeJavascriptUrl(rawKey, baseUrl)) {
        add(
          rawKey,
          item && typeof item === 'object' && !Array.isArray(item)
            ? (item as Record<string, unknown>)
            : null,
          childLocation,
        );
      }
      visit(item, depth + 1, childJavascriptContainer, childLocation);
      if (candidates.size >= MAX_JAVASCRIPT) break;
    }
  };

  visit(asset.extra, 0, false, 'extra');
  visit(asset.raw, 0, false, 'raw');
  return [...candidates.values()].map(
    ({ explicitly_key: _explicit, has_sourcemap: _map, ...item }) => item,
  );
}

function mergeJavascriptCandidate(
  previous: JavascriptCandidate,
  incoming: JavascriptCandidate,
): JavascriptCandidate {
  return {
    ...previous,
    kind: previous.kind === 'unknown' ? incoming.kind : previous.kind,
    size: incoming.size ?? previous.size,
    content_hash: incoming.content_hash ?? previous.content_hash,
    sourcemap_url: incoming.sourcemap_url ?? previous.sourcemap_url,
    endpoint_count: Math.max(previous.endpoint_count ?? 0, incoming.endpoint_count ?? 0) || null,
    metadata: {
      ...(previous.metadata ?? {}),
      ...(incoming.metadata ?? {}),
      reported: incoming.metadata?.reported ?? previous.metadata?.reported,
    },
    noise_reason: incoming.noise_reason || previous.noise_reason || '',
    explicitly_key: previous.explicitly_key || incoming.explicitly_key,
    has_sourcemap: previous.has_sourcemap || incoming.has_sourcemap,
  };
}

function scoreJavascript(
  candidate: JavascriptCandidate,
): Pick<AssetJavascript, 'is_key' | 'key_score' | 'reasons'> {
  let score = 0;
  const reasons: string[] = [];
  const name = candidate.file_name.toLowerCase();
  const actualEvidence=!!candidate.content_hash||(candidate.size??0)>0||(candidate.endpoint_count??0)>0||candidate.has_sourcemap;
  if (candidate.explicitly_key) {
    score += 100;
    reasons.push('explicit important marker');
  }
  if (/(?:^|[._-])(config|env)(?:[._-]|$)/i.test(name)) {
    score += 45;
    reasons.push('configuration or environment bundle');
  }
  if (/(?:^|[._-])(entry|main|app|index)(?:[._-]|$)/i.test(name)) {
    score += 30;
    reasons.push('entry or application bundle');
  }
  if (/(?:^|[._-])runtime(?:[._-]|$)/i.test(name)) {
    score += 30;
    reasons.push('runtime bundle');
  }
  if (candidate.has_sourcemap) {
    score += 20;
    reasons.push('source map reported');
  }
  if ((candidate.endpoint_count ?? 0) > 0) {
    const endpointScore = Math.min(
      40,
      10 + Math.ceil(Math.log2((candidate.endpoint_count ?? 0) + 1) * 5),
    );
    score += endpointScore;
    reasons.push(
      `${candidate.endpoint_count} API endpoint${candidate.endpoint_count === 1 ? '' : 's'} reported`,
    );
  }
  if(!actualEvidence&&!candidate.explicitly_key&&score>20){score=20;reasons.push('reference only; content not verified');}
  return { is_key: score >= 30, key_score: score, reasons };
}


function javascriptBaseUrl(
  rawUrl: string | null,
  host: string | null,
  protocol: string | null,
): string | null {
  const primary = normalizeHttpUrl(rawUrl);
  if (primary) return primary;
  if (!host) return null;
  const scheme = protocol === 'http' || protocol === 'https' ? protocol : 'https';
  const authority = host.includes(':') && !host.startsWith('[') ? `[${host}]` : host;
  return normalizeHttpReference(`${scheme}://${authority}/`, null);
}

function normalizeJavascriptUrl(value: unknown, baseUrl: string | null): string | null {
  const normalized = normalizeHttpReference(value, baseUrl);
  if (!normalized) return null;
  try {
    const parsed = new URL(normalized);
    return /\.(?:m?js)$/i.test(parsed.pathname) ? normalized : null;
  } catch {
    return null;
  }
}

function normalizeHttpReference(value: unknown, baseUrl: string | null): string | null {
  if (typeof value !== 'string' || !value.trim() || value.length > 16_384) return null;
  const raw = value.trim().replace(/[),.;\]}]+$/, '');
  try {
    const parsed = raw.startsWith('//')
      ? new URL(`${baseUrl ? new URL(baseUrl).protocol : 'https:'}${raw}`)
      : baseUrl
        ? new URL(raw, baseUrl)
        : new URL(raw);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return null;
    parsed.hash = '';
    const normalized = parsed.toString();
    return normalized.length <= 4096 ? normalized : null;
  } catch {
    return null;
  }
}

function javascriptFileName(pathname: string): string {
  const raw = pathname.split('/').filter(Boolean).at(-1) ?? '';
  try {
    return decodeURIComponent(raw).slice(0, 512);
  } catch {
    return raw.slice(0, 512);
  }
}

function normalizedObject(record: Record<string, unknown>): Record<string, unknown> {
  return Object.fromEntries(
    Object.entries(record)
      .slice(0, 256)
      .map(([key, value]) => [normalizePayloadKey(key), value]),
  );
}

function normalizePayloadKey(key: string): string {
  return key
    .replace(/([a-z0-9])([A-Z])/g, '$1_$2')
    .toLowerCase()
    .replace(/[.\s-]+/g, '_');
}

function javascriptHash(record: Record<string, unknown>): {
  value: string | null;
  algorithm: string | null;
} {
  for (const key of JAVASCRIPT_HASH_KEYS) {
    let value = record[key];
    let algorithm: string | null = key === 'content_hash' || key === 'hash' ? null : key;
    if (key === 'hash' && value && typeof value === 'object' && !Array.isArray(value)) {
      const nested = normalizedObject(value as Record<string, unknown>);
      const nestedKey = JAVASCRIPT_HASH_KEYS.find(
        (item) => item !== 'hash' && nested[item] !== undefined,
      );
      if (nestedKey) {
        value = nested[nestedKey];
        algorithm = nestedKey === 'content_hash' || nestedKey === 'hash' ? null : nestedKey;
      }
    }
    if (typeof value !== 'string' && typeof value !== 'number') continue;
    const hash = clip(value, 256).toLowerCase();
    if (hash) return { value: hash, algorithm };
  }
  return { value: null, algorithm: null };
}

function boundedInteger(value: unknown, maximum: number): number | null {
  if (value === null || value === undefined || value === '') return null;
  const parsed = typeof value === 'number' ? value : Number(value);
  if (!Number.isFinite(parsed) || parsed < 0) return null;
  return Math.min(maximum, Math.trunc(parsed));
}

function truthyMarker(value: unknown): boolean {
  if (value === true || value === 1) return true;
  return (
    typeof value === 'string' &&
    ['1', 'true', 'yes', 'key', 'important'].includes(value.trim().toLowerCase())
  );
}

function normalizedList(value: string[] | null, maxItems: number): string[] | null {
  if (!Array.isArray(value)) return null;
  const items = [...new Set(value.map((item) => clip(item, 512)).filter(Boolean))]
    .slice(0, maxItems)
    .sort((left, right) => left.localeCompare(right));
  return items.length ? items : null;
}

function factText(value: unknown): string {
  if (typeof value === 'string' || typeof value === 'number' || typeof value === 'boolean') {
    return clip(value, 4096);
  }
  return stableJson(value).slice(0, 4096);
}

function normalizeHttpUrl(value: unknown): string | null {
  if (typeof value !== 'string' || !value.trim() || value.length > 16_384) return null;
  try {
    const url = new URL(value.trim().replace(/[),.;\]}]+$/, ''));
    if (url.protocol !== 'http:' && url.protocol !== 'https:') return null;
    url.hash = '';
    const normalized = url.toString();
    return normalized.length <= 4096 ? normalized : null;
  } catch {
    return null;
  }
}

function collectUrls(values: unknown[]): Set<string> {
  const output = new Set<string>();
  let nodes = 0;
  const visit = (value: unknown, depth: number) => {
    nodes += 1;
    if (nodes > MAX_NODES || depth > MAX_DEPTH || output.size >= MAX_URLS) return;
    if (typeof value === 'string') {
      for (const match of value.match(/https?:\/\/[^\s"'<>\\]+/gi) ?? []) {
        const url = normalizeHttpUrl(match);
        if (url) output.add(url);
        if (output.size >= MAX_URLS) break;
      }
      return;
    }
    if (Array.isArray(value)) {
      for (const item of value.slice(0, 512)) visit(item, depth + 1);
      return;
    }
    if (value && typeof value === 'object') {
      for (const item of Object.values(value as Record<string, unknown>).slice(0, 512))
        visit(item, depth + 1);
    }
  };
  for (const value of values) visit(value, 0);
  return output;
}

function collectNamedValues(values: unknown[], names: Set<string>): unknown[] {
  return collectNamedEntries(values, names).flatMap(([, value]) => scalarValues(value));
}

function collectNamedEntries(values: unknown[], names: Set<string>): Array<[string, unknown]> {
  const output: Array<[string, unknown]> = [];
  let nodes = 0;
  const visit = (value: unknown, depth: number) => {
    nodes += 1;
    if (nodes > MAX_NODES || depth > MAX_DEPTH || output.length >= MAX_FACTS) return;
    if (Array.isArray(value)) {
      for (const item of value.slice(0, 256)) visit(item, depth + 1);
      return;
    }
    if (!value || typeof value !== 'object') return;
    for (const [rawKey, item] of Object.entries(value as Record<string, unknown>).slice(0, 256)) {
      const key = rawKey.toLowerCase().replace(/[.\s-]+/g, '_');
      if (names.has(key)) output.push([key, item]);
      visit(item, depth + 1);
      if (output.length >= MAX_FACTS) break;
    }
  };
  for (const value of values) visit(value, 0);
  return output;
}

function scalarValues(value: unknown): unknown[] {
  if (value === null || value === undefined) return [];
  if (Array.isArray(value)) return value.slice(0, 64).flatMap(scalarValues);
  if (typeof value === 'object') return [value];
  return [value];
}

function collectCertificateFacts(
  certificate: object,
  addFact: (
    category: 'certificate',
    key: unknown,
    value: unknown,
    metadata?: Record<string, unknown> | null,
  ) => void,
): void {
  let count = 0;
  const visit = (value: unknown, path: string, depth: number) => {
    if (count >= 128 || depth > 4 || value === null || value === undefined) return;
    if (Array.isArray(value)) {
      for (const item of value.slice(0, 64)) visit(item, path, depth + 1);
      return;
    }
    if (typeof value === 'object') {
      for (const [key, item] of Object.entries(value as Record<string, unknown>).slice(0, 128)) {
        visit(item, path ? `${path}.${key}` : key, depth + 1);
      }
      return;
    }
    count += 1;
    addFact('certificate', path || 'certificate', value);
  };
  visit(certificate, '', 0);
}

function isSameDomain(host: string, domain: string | null): boolean {
  const root = String(domain || '').toLowerCase();
  return Boolean(root && (host === root || host.endsWith(`.${root}`)));
}

/**
 * 这套一次性回填已经做到第几版。跑完把版本号写进 SQLite 文件头的 user_version，
 * 下次启动直接跳过 —— 见 backfillLegacyIntelligenceOnce()。
 *
 * 什么时候要 +1：回填逻辑本身变了（比如 extractJavascript 多认一类脚本），需要对存量数据
 * 重跑一遍时。只想手动重跑一次而不改代码，把库里的值改回 0 即可：
 *   docker exec -i assetx-api node -e "require('node:sqlite');..." <<< "PRAGMA user_version=0"
 */
const LEGACY_BACKFILL_VERSION = 1;

async function legacyBackfillVersion(): Promise<number> {
  const row = (await db.prepare('PRAGMA user_version').get()) as
    | { user_version?: number }
    | undefined;
  return Number(row?.user_version ?? 0) || 0;
}

/**
 * 启动路径专用：只在从没跑过（或回填逻辑升过版）时才真跑一遍，否则直接跳过并返回 null。
 *
 * 为什么需要拦这一道：下面那个函数的第三个游标要 `SELECT a.raw`，而 raw 是 assets 里
 * 最宽的一列（21GB 生产库平均行宽 3846B，绝大部分在这一列），每行还要 JSON 解析 + 跑一遍
 * extractJavascript。它又是 buildApp() 的第一句、同步、在 listen 之前 —— 生产实测每次启动
 * 烧 9~10 分钟、读 10.5GB，端口全程不通，而这时候所有 INSERT OR IGNORE 早已全部命中、
 * changes 一律是 0。它的文档注释本来就写着 "Call once"，只是从来没有东西拦住第二次。
 *
 * 用 user_version 而不是新建一张 meta 表：它是 SQLite 文件头里现成的 32 位整数，
 * 读写不碰数据页也不用改 schema（这个库的 22 张表里没有任何 kv/meta 表可以搭便车）。
 */
export async function backfillLegacyIntelligenceOnce(): Promise<ReturnType<
  typeof backfillLegacyIntelligence
> | null> {
  // The PostgreSQL migration already copied the derived intelligence tables;
  // rerunning this SQLite-only historical backfill would needlessly scan the
  // multi-gigabyte raw asset column during every staging boot.
  if (config.databaseUrl) return null;
  if ((await legacyBackfillVersion()) >= LEGACY_BACKFILL_VERSION) return null;
  const result = await backfillLegacyIntelligence();
  // 必须写在回填返回之后：函数内部中途抛错会 ROLLBACK 掉整个 SAVEPOINT 并继续往外抛，
  // 这一行就不会执行，水位也就不会被提前点亮，下次启动照样重来。
  // PRAGMA 不接受绑定参数，只能拼接；拼的是本文件里的字面量常量，与任何外部输入无关。
  await db.exec(`PRAGMA user_version = ${LEGACY_BACKFILL_VERSION}`);
  return result;
}

/**
 * Idempotently seeds source/path intelligence for databases created before these tables.
 * Call once after schema.sql has been applied: `backfillLegacyIntelligence()`.
 *
 * 无条件执行。启动路径请走 backfillLegacyIntelligenceOnce()。
 */
export async function backfillLegacyIntelligence(batchSize = 2_000): Promise<{
  sources: number;
  paths: number;
  javascript: number;
  javascriptVersions: number;
}> {
  const size = Math.max(1, Math.min(10_000, Math.trunc(batchSize) || 2_000));
  const insertSource = db.prepare(`
    INSERT OR IGNORE INTO asset_sources(
      asset_id,source,first_seen,last_seen,seen_count,last_task_id,metadata
    ) VALUES(?,?,?,?,1,?,?)
  `);
  const insertPath = db.prepare(`
    INSERT OR IGNORE INTO asset_paths(
      asset_id,source,url,path,query_string,status_code,title,body_size,risk,
      first_seen,last_seen,seen_count,metadata
    ) VALUES(?,?,?,?,?,?,?,?,?,?,?,1,?)
  `);
  const insertJavascript = db.prepare(`
    INSERT OR IGNORE INTO asset_javascript(
      asset_id,source,url,host,file_name,kind,is_key,key_score,reasons,size,
      content_hash,sourcemap_url,endpoint_count,metadata,first_seen,last_seen,seen_count
    ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,1)
  `);
  const findJavascript = db.prepare(`
    SELECT id FROM asset_javascript WHERE asset_id=? AND source=? AND url=?
  `);
  const insertJavascriptVersion = db.prepare(`
    INSERT OR IGNORE INTO asset_javascript_versions(
      javascript_id,content_hash,size,observed_at,metadata
    ) VALUES(?,?,?,?,?)
  `);
  let sources = 0;
  let paths = 0;
  let javascript = 0;
  let javascriptVersions = 0;
  return await db.transaction(async () => {
    let sourceCursor = 0;
    while (true) {
      const rows = (await db
        .prepare(
          `
        SELECT a.id,a.source,a.first_seen,a.last_seen,a.task_id
        FROM assets a
        WHERE a.id>?
        ORDER BY a.id
        LIMIT ?
      `,
        )
        .all(sourceCursor, size)) as Array<Record<string, any>>;
      if (!rows.length) break;
      for (const row of rows) {
        sourceCursor = Number(row.id);
        const source = clip(row.source, 64).toLowerCase() || 'unknown';
        const now = new Date().toISOString();
        const result = await insertSource.run(
          row.id,
          source,
          row.first_seen || now,
          row.last_seen || row.first_seen || now,
          row.task_id ?? null,
          '{"backfilled":true}',
        );
        sources += Number(result.changes);
      }
    }
    let pathCursor = 0;
    while (true) {
      const rows = (await db
        .prepare(
          `
        SELECT a.id,a.source,a.url,a.status_code,a.title,a.body_size,a.risk,a.first_seen,a.last_seen
        FROM assets a
        WHERE a.id>? AND a.url IS NOT NULL AND trim(a.url)<>''
        ORDER BY a.id
        LIMIT ?
      `,
        )
        .all(pathCursor, size)) as Array<Record<string, any>>;
      if (!rows.length) break;
      for (const row of rows) {
        pathCursor = Number(row.id);
        const normalized = normalizeHttpUrl(row.url);
        if (!normalized) continue;
        const parsed = new URL(normalized);
        const source = clip(row.source, 64).toLowerCase() || 'unknown';
        const now = new Date().toISOString();
        const result = await insertPath.run(
          row.id,
          source,
          normalized,
          `${parsed.pathname || '/'}${parsed.search}`.slice(0, 4096),
          parsed.search.slice(1, 2048),
          row.status_code,
          clip(row.title, 2048) || null,
          row.body_size,
          row.risk || 'info',
          row.first_seen || now,
          row.last_seen || row.first_seen || now,
          '{"backfilled":true}',
        );
        paths += Number(result.changes);
      }
    }
    let javascriptCursor = 0;
    while (true) {
      const rows = (await db
        .prepare(
          `
        SELECT a.id,a.source,a.url,a.host,a.protocol,a.extra,a.raw,a.first_seen,a.last_seen
        FROM assets a
        WHERE a.id>? AND (a.extra IS NOT NULL OR a.raw IS NOT NULL)
        ORDER BY a.id
        LIMIT ?
      `,
        )
        .all(javascriptCursor, size)) as Array<Record<string, any>>;
      if (!rows.length) break;
      for (const row of rows) {
        javascriptCursor = Number(row.id);
        const source = clip(row.source, 64).toLowerCase() || 'unknown';
        const now = new Date().toISOString();
        const firstSeen = row.first_seen || now;
        const lastSeen = row.last_seen || firstSeen;
        const legacyAsset = {
          url: row.url ?? null,
          host: row.host ?? null,
          protocol: row.protocol ?? null,
          extra: parseStoredJson(row.extra),
          raw: parseStoredJson(row.raw),
        } as NormalizedAsset;
        for (const script of extractJavascript(legacyAsset).slice(0, MAX_JAVASCRIPT)) {
          const metadata = { ...(script.metadata ?? {}), backfilled: true };
          const result = await insertJavascript.run(
            row.id,
            source,
            script.url,
            script.host,
            script.file_name,
            script.kind,
            script.is_key ? 1 : 0,
            script.key_score,
            toJsonText(script.reasons, 8 * 1024),
            script.size,
            script.content_hash,
            script.sourcemap_url,
            script.endpoint_count,
            toJsonText(metadata, 16 * 1024),
            firstSeen,
            lastSeen,
          );
          javascript += Number(result.changes);
          if (!script.content_hash) continue;
          const current = (await findJavascript.get(row.id, source, script.url)) as
            | { id: number }
            | undefined;
          if (!current) continue;
          const versionResult = await insertJavascriptVersion.run(
            current.id,
            script.content_hash,
            script.size,
            lastSeen,
            toJsonText(
              {
                key_score: script.key_score,
                reasons: script.reasons,
                sourcemap_url: script.sourcemap_url,
                endpoint_count: script.endpoint_count,
                ...metadata,
              },
              16 * 1024,
            ),
          );
          javascriptVersions += Number(versionResult.changes);
        }
      }
    }
    return { sources, paths, javascript, javascriptVersions };
  });
}

function parseStoredJson(value: unknown): unknown {
  if (typeof value !== 'string') return value;
  try {
    return JSON.parse(value);
  } catch {
    return null;
  }
}
