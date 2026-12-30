const DEFAULT_COLUMNS = [
  'type',
  'host',
  'domain',
  'ip',
  'port',
  'protocol',
  'url',
  'title',
  'status_code',
  'body_size',
  'server',
  'frameworks',
  'org',
  'country',
  'province',
  'city',
  'asn',
  'icp',
  'risk',
  'tags',
  'source',
  'vendor',
  'scope',
  'first_seen',
  'last_seen',
];

function esc(v: unknown): string {
  if (v === null || v === undefined) return '';
  const raw = Array.isArray(v)
    ? v.map(String).join('|')
    : typeof v === 'object'
      ? JSON.stringify(v)
      : String(v);
  // Prevent spreadsheet applications from interpreting untrusted cells as formulas.
  const s = /^[=+\-@\t\r]/.test(raw) ? `'${raw}` : raw;
  if (/[",\n\r]/.test(s)) return `"${s.replace(/"/g, '""')}"`;
  return s;
}

export function toCsv(rows: Record<string, unknown>[], columns = DEFAULT_COLUMNS): string {
  const header = columns.join(',');
  const body = rows.map((r) => columns.map((c) => esc(r[c])).join(','));
  return [header, ...body].join('\n');
}

export function parseCsv(text: string): Record<string, string>[] {
  const src = String(text || '').replace(/^\uFEFF/, '');
  if (!src.trim()) return [];
  const rows: string[][] = [];
  let row: string[] = [];
  let cell = '';
  let i = 0;
  let inQuotes = false;
  while (i < src.length) {
    const c = src[i];
    if (inQuotes) {
      if (c === '"') {
        if (src[i + 1] === '"') {
          cell += '"';
          i += 2;
          continue;
        }
        inQuotes = false;
        i++;
        continue;
      }
      cell += c;
      i++;
      continue;
    }
    if (c === '"') {
      inQuotes = true;
      i++;
      continue;
    }
    if (c === ',') {
      row.push(cell);
      cell = '';
      i++;
      continue;
    }
    if (c === '\n') {
      row.push(cell);
      rows.push(row);
      row = [];
      cell = '';
      i++;
      continue;
    }
    if (c === '\r') {
      i++;
      continue;
    }
    cell += c;
    i++;
  }
  if (cell.length || row.length) {
    row.push(cell);
    rows.push(row);
  }
  if (!rows.length) return [];
  const headers = rows[0].map((h) => h.trim());
  const out: Record<string, string>[] = [];
  for (const r of rows.slice(1)) {
    if (r.every((x) => !String(x).trim())) continue;
    const obj: Record<string, string> = {};
    headers.forEach((h, idx) => {
      if (h) obj[h] = r[idx] ?? '';
    });
    out.push(obj);
  }
  return out;
}

function splitList(v: string): string[] | undefined {
  const a = v
    .split(/[|,;]/)
    .map((x) => x.trim())
    .filter(Boolean);
  return a.length ? a : undefined;
}

/** 把 CSV 行转成 ingest 资产对象 */
export function csvRowToAsset(row: Record<string, string>): Record<string, unknown> {
  const g = (...keys: string[]) => {
    for (const k of keys) {
      const v = row[k];
      if (v != null && String(v).trim() !== '') return String(v).trim();
    }
    return undefined;
  };
  const num = (v?: string) => {
    if (v == null || v === '') return undefined;
    const n = Number(v);
    return Number.isFinite(n) ? n : undefined;
  };
  const frameworks = g('frameworks', 'fingerprints', 'tech');
  const tags = g('tags', 'tag');
  const out: Record<string, unknown> = {
    type: g('type'),
    host: g('host', 'hostname'),
    domain: g('domain', 'scope', 'root'),
    ip: g('ip'),
    port: num(g('port')),
    protocol: g('protocol', 'proto'),
    url: g('url'),
    title: g('title', 'web_title', 'name'),
    status_code: num(g('status_code', 'status', 'code')),
    body_size: num(g('body_size', 'size', 'length')),
    server: g('server', 'webserver'),
    org: g('org', 'organization', 'company', 'vendor'),
    country: g('country'),
    province: g('province', 'region'),
    city: g('city'),
    asn: g('asn'),
    icp: g('icp', 'icpNo'),
    risk: g('risk', 'severity'),
    source: g('source'),
    vendor: g('vendor', 'vendor_name'),
    scope: g('scope', 'scope_domain', 'root'),
    first_seen: g('first_seen', 'created_at'),
    last_seen: g('last_seen', 'updated_at'),
  };
  if (frameworks) out.frameworks = splitList(frameworks);
  if (tags) out.tags = splitList(tags);
  return Object.fromEntries(Object.entries(out).filter(([, v]) => v !== undefined && v !== ''));
}

export const CSV_COLUMNS = DEFAULT_COLUMNS;
export const CSV_TEMPLATE = DEFAULT_COLUMNS.join(',') + '\n';
