import type { FastifyInstance, FastifyRequest, FastifyReply } from 'fastify';
import { z } from 'zod';
import { requireAuth } from '../auth';
import { db } from '../db';
import { allowedVendorIds, vendorScopeSql } from '../lib/vendorScope';

export const relationQuery = z.object({
  host: z.string().trim().min(1).max(512),
  limit: z.coerce.number().int().min(20).max(1_000).default(300),
});

const booleanQuery = z.preprocess((value) => {
  if (value === undefined) return undefined;
  if (value === true || value === 'true' || value === '1') return true;
  if (value === false || value === 'false' || value === '0') return false;
  return value;
}, z.boolean());

const javascriptQuery = z.object({
  host: z.string().trim().min(1).max(512).optional(),
  key_only: booleanQuery.default(true),
  include_noise: booleanQuery.default(false),
  page: z.coerce.number().int().min(1).max(1_000_000).default(1),
  size: z.coerce.number().int().min(1).max(200).default(50),
  q: z.string().trim().max(2048).optional(),
});

type AssetRelationRow = {
  id: number;
  type: string;
  host: string | null;
  domain: string | null;
  ip: string | null;
  port: number | null;
  protocol: string | null;
  url: string | null;
  title: string | null;
  cname: string | null;
  risk: string;
  source: string;
  last_seen: string;
};

type RelationNode = {
  id: string;
  type: 'host' | 'domain' | 'ip' | 'cname' | 'service' | 'url';
  label: string;
  risk?: string;
  metadata?: Record<string, unknown>;
};

type RelationEdge = {
  id: string;
  source: string;
  target: string;
  relation:
    | 'belongs_to'
    | 'resolves_to'
    | 'cname'
    | 'exposes'
    | 'links_to'
    | 'shared_domain'
    | 'shared_ip';
  metadata?: Record<string, unknown>;
};

type JavascriptRow = Record<string, any> & {
  id: number;
  asset_id: number;
  asset_host?: string | null;
  url: string;
};

function placeholders(values: unknown[]): string {
  return values.map(() => '?').join(',');
}

function uniqueStrings(values: Array<string | null>): string[] {
  return [...new Set(values.map((value) => value?.trim().toLowerCase() || '').filter(Boolean))];
}

function parseJson(value: unknown): unknown {
  if (typeof value !== 'string') return value;
  try {
    return JSON.parse(value);
  } catch {
    return value;
  }
}

async function decorateJavascriptRows(rows: JavascriptRow[]): Promise<Array<Record<string, any>>> {
  if (!rows.length) return [];
  const ids = rows.map((row) => Number(row.id));
  const versions = (await db
    .prepare(
      `
    SELECT id,javascript_id,content_hash,size,observed_at,metadata
    FROM asset_javascript_versions
    WHERE javascript_id IN (${placeholders(ids)})
    ORDER BY observed_at DESC,id DESC
  `,
    )
    .all(...ids)) as Array<Record<string, any>>;
  const versionsByJavascript = new Map<number, Array<Record<string, any>>>();
  for (const version of versions) {
    const javascriptId = Number(version.javascript_id);
    const list = versionsByJavascript.get(javascriptId) || [];
    list.push({ ...version, metadata: parseJson(version.metadata) });
    versionsByJavascript.set(javascriptId, list);
  }
  return rows.map((row) => ({
    ...row,
    is_key: Boolean(row.is_key),
    key_score: Number(row.key_score || 0),
    endpoint_count: Number(row.endpoint_count || 0),
    seen_count: Number(row.seen_count || 0),
    reasons: parseJson(row.reasons) || [],
    metadata: parseJson(row.metadata),
    versions: versionsByJavascript.get(Number(row.id)) || [],
  }));
}

export default async function intelligenceRoutes(app: FastifyInstance) {
  app.get('/api/intelligence/javascript', { preHandler: requireAuth }, queryJavascript);
  app.get('/api/intelligence/relations', { preHandler: requireAuth }, queryAssetRelations);
}

export async function queryJavascript(req: FastifyRequest) {
    const query = javascriptQuery.parse(req.query || {});
    const conditions: string[] = [];
    if(!query.include_noise)conditions.push("aj.noise_reason=''");
    const params: Array<string | number> = [];
    // 这两条查询本来就 JOIN 了 assets，直接在 WHERE 上加一条 vendor 条件即可，
    // 不需要 vendorScopeSub 那种子查询写法。
    const ids=await allowedVendorIds(req);
    const scope = vendorScopeSql(ids);
    conditions.push(scope.sql);
    params.push(...scope.params);
    if (query.host) {
      conditions.push('lower(a.host)=?');
      params.push(query.host.toLowerCase());
    }
    if (query.key_only) conditions.push('aj.is_key=1');
    if (query.q) {
      conditions.push(`(
        instr(lower(aj.url),lower(?))>0 OR
        instr(lower(COALESCE(aj.file_name,'')),lower(?))>0 OR
        instr(lower(COALESCE(aj.host,'')),lower(?))>0 OR
        instr(lower(COALESCE(aj.reasons,'')),lower(?))>0
      )`);
      params.push(query.q, query.q, query.q, query.q);
    }
    const where = conditions.length ? conditions.join(' AND ') : '1=1';
    // asset_id is NOT NULL with a validated FK. The unrestricted count only
    // needs to exclude hidden parent IDs; reading all parent asset rows first
    // forces millions of unrelated heap reads. Limited/host views retain the
    // parent join and its exact SRC predicate.
    const needsAssets=ids!==null||Boolean(query.host);
    const eligibleFrom=needsAssets?'asset_javascript aj JOIN assets_visible a ON a.id=aj.asset_id':'asset_javascript aj';
    const eligibleWhere=needsAssets?where:`${where} AND NOT EXISTS(SELECT 1 FROM asset_quality_hidden hidden WHERE hidden.asset_id=aj.asset_id)`;
    const total = Number(
      (
        (await db
          .prepare(
            `
      SELECT COUNT(*) AS total
      FROM ${eligibleFrom}
      WHERE ${eligibleWhere}
    `,
          )
          .get(...params)) as { total: number }
      ).total,
    );
    const rows = (await db
      .prepare(
        `
      WITH selected AS MATERIALIZED (
        SELECT aj.id FROM ${eligibleFrom} WHERE ${eligibleWhere}
        ORDER BY aj.is_key DESC,aj.key_score DESC,aj.last_seen DESC,aj.id DESC
        LIMIT ? OFFSET ?
      )
      SELECT aj.id,aj.asset_id,a.host AS asset_host,aj.source,aj.url,aj.host,aj.file_name,
        aj.kind,aj.is_key,aj.key_score,aj.reasons,aj.size,aj.content_hash,aj.sourcemap_url,
        aj.endpoint_count,aj.metadata,aj.first_seen,aj.last_seen,aj.seen_count,aj.noise_reason
      FROM selected p JOIN asset_javascript aj ON aj.id=p.id
      JOIN assets_visible a ON a.id=aj.asset_id
      ORDER BY aj.is_key DESC,aj.key_score DESC,aj.last_seen DESC,aj.id DESC
    `,
      )
      .all(...params, query.size, (query.page - 1) * query.size)) as JavascriptRow[];
    return {
      items: await decorateJavascriptRows(rows),
      total,
      page: query.page,
      size: query.size,
    };
}


export async function queryAssetRelations(req: FastifyRequest, reply: FastifyReply) {
  const query = relationQuery.parse(req.query || {});
  const target = query.host.toLowerCase();
  // 关系图整张图都由 seed 长出来（外链、JS 都按 seedIds 取），seed 收敛了下游自动收敛；
  // 但 related 那一跳是按 domain/ip/cname 横向扩的，会跨到别家厂商，得单独再挡一次。
  const scope = vendorScopeSql(await allowedVendorIds(req), '');
  const seed = (await db
    .prepare(
      `
    SELECT id,type,host,domain,ip,port,protocol,url,title,cname,risk,source,last_seen
    FROM assets_visible
    WHERE (lower(host)=? OR lower(domain)=? OR ip=?) AND ${scope.sql}
    ORDER BY last_seen DESC LIMIT 500
  `,
    )
    .all(target, target, target, ...scope.params)) as AssetRelationRow[];
  if (!seed.length) return reply.code(404).send({ error: 'not found' });

  const domains = uniqueStrings(seed.map((row) => row.domain));
  const ips = uniqueStrings(seed.map((row) => row.ip));
  const cnames = uniqueStrings(seed.map((row) => row.cname));
  const conditions: string[] = [];
  const params: any[] = [];
  if (domains.length) {
    conditions.push(`lower(domain) IN (${placeholders(domains)})`);
    params.push(...domains);
  }
  if (ips.length) {
    conditions.push(`ip IN (${placeholders(ips)})`);
    params.push(...ips);
  }
  if (cnames.length) {
    conditions.push(
      `lower(host) IN (${placeholders(cnames)}) OR lower(cname) IN (${placeholders(cnames)})`,
    );
    params.push(...cnames, ...cnames);
  }
  const related = conditions.length
    ? ((await db
        .prepare(
          `
        SELECT id,type,host,domain,ip,port,protocol,url,title,cname,risk,source,last_seen
        FROM assets_visible
        WHERE (${conditions.map((condition) => `(${condition})`).join(' OR ')}) AND ${scope.sql}
        ORDER BY last_seen DESC LIMIT ?
      `,
        )
        .all(...params, ...scope.params, query.limit)) as AssetRelationRow[])
    : seed;

  const rowsById = new Map<number, AssetRelationRow>();
  for (const row of [...seed, ...related]) rowsById.set(row.id, row);
  const rows = [...rowsById.values()];
  const nodes = new Map<string, RelationNode>();
  const edges = new Map<string, RelationEdge>();
  const seedHosts = new Set(uniqueStrings(seed.map((row) => row.host)));

  const addNode = (node: RelationNode) => {
    if (!nodes.has(node.id) && nodes.size < query.limit * 3) nodes.set(node.id, node);
  };
  const addEdge = (edge: Omit<RelationEdge, 'id'>) => {
    if (!nodes.has(edge.source) || !nodes.has(edge.target)) return;
    const id = `${edge.source}|${edge.relation}|${edge.target}`;
    if (!edges.has(id) && edges.size < query.limit * 5) edges.set(id, { ...edge, id });
  };

  for (const row of rows) {
    const host = row.host?.toLowerCase() || null;
    const hostId = host ? `host:${host}` : null;
    if (hostId) {
      addNode({
        id: hostId,
        type: 'host',
        label: host!,
        risk: row.risk,
        metadata: {
          title: row.title,
          source: row.source,
          last_seen: row.last_seen,
          seed: seedHosts.has(host!),
        },
      });
    }
    if (row.domain) {
      const domain = row.domain.toLowerCase();
      const domainId = `domain:${domain}`;
      addNode({ id: domainId, type: 'domain', label: domain });
      if (hostId && host !== domain)
        addEdge({ source: hostId, target: domainId, relation: 'belongs_to' });
    }
    if (row.ip) {
      const ipId = `ip:${row.ip}`;
      addNode({ id: ipId, type: 'ip', label: row.ip });
      if (hostId) addEdge({ source: hostId, target: ipId, relation: 'resolves_to' });
    }
    if (row.cname && hostId) {
      const cname = row.cname.toLowerCase();
      const cnameId = `cname:${cname}`;
      addNode({ id: cnameId, type: 'cname', label: cname });
      addEdge({ source: hostId, target: cnameId, relation: 'cname' });
    }
    if (row.port !== null && (hostId || row.ip)) {
      const parentId = hostId || `ip:${row.ip}`;
      if (!hostId && row.ip) addNode({ id: parentId, type: 'ip', label: row.ip });
      const serviceLabel = `${row.protocol || 'tcp'}/${row.port}`;
      const serviceId = `service:${parentId}:${serviceLabel}`;
      addNode({
        id: serviceId,
        type: 'service',
        label: serviceLabel,
        metadata: { source: row.source },
      });
      addEdge({ source: parentId, target: serviceId, relation: 'exposes' });
    }
  }

  for (const row of rows) {
    if (!row.host || seedHosts.has(row.host.toLowerCase())) continue;
    const relatedHostId = `host:${row.host.toLowerCase()}`;
    for (const seedRow of seed) {
      const seedHostId = seedRow.host ? `host:${seedRow.host.toLowerCase()}` : null;
      if (!seedHostId || seedHostId === relatedHostId) continue;
      if (
        seedRow.domain &&
        row.domain &&
        seedRow.domain.toLowerCase() === row.domain.toLowerCase()
      ) {
        addEdge({ source: seedHostId, target: relatedHostId, relation: 'shared_domain' });
      }
      if (seedRow.ip && row.ip && seedRow.ip === row.ip) {
        addEdge({ source: seedHostId, target: relatedHostId, relation: 'shared_ip' });
      }
    }
  }

  const seedIds = seed.map((row) => row.id);
  const externalRows = (await db
    .prepare(
      `
    SELECT asset_id,url,host,relation,source,last_seen
    FROM external_urls
    WHERE asset_id IN (${placeholders(seedIds)})
    ORDER BY last_seen DESC LIMIT ?
  `,
    )
    .all(...seedIds, query.limit)) as Array<{
    asset_id: number;
    url: string;
    host: string | null;
    relation: string;
    source: string;
    last_seen: string;
  }>;
  const seedById = new Map(seed.map((row) => [row.id, row]));
  const javascriptRows = (await db
    .prepare(
      `
    SELECT asset_id,url,host,file_name,kind,key_score,reasons,endpoint_count,source,last_seen
    FROM asset_javascript
    WHERE is_key=1 AND asset_id IN (${placeholders(seedIds)})
    ORDER BY key_score DESC,last_seen DESC,id DESC LIMIT ?
  `,
    )
    .all(...seedIds, query.limit)) as Array<Record<string, any>>;
  for (const javascript of javascriptRows) {
    const owner = seedById.get(Number(javascript.asset_id));
    if (!owner?.host) continue;
    const urlId = `url:${javascript.url}`;
    addNode({
      id: urlId,
      type: 'url',
      label: String(javascript.url),
      metadata: {
        host: javascript.host,
        file_name: javascript.file_name,
        kind: javascript.kind,
        javascript: true,
        is_key: true,
        key_score: Number(javascript.key_score || 0),
        reasons: parseJson(javascript.reasons) || [],
        endpoint_count: Number(javascript.endpoint_count || 0),
        source: javascript.source,
        last_seen: javascript.last_seen,
      },
    });
    addEdge({
      source: `host:${owner.host.toLowerCase()}`,
      target: urlId,
      relation: 'links_to',
      metadata: { scope: 'javascript', key_score: Number(javascript.key_score || 0) },
    });
  }
  for (const external of externalRows) {
    const owner = seedById.get(external.asset_id);
    if (!owner?.host) continue;
    const urlId = `url:${external.url}`;
    addNode({
      id: urlId,
      type: 'url',
      label: external.url,
      metadata: {
        host: external.host,
        relation: external.relation,
        source: external.source,
        last_seen: external.last_seen,
      },
    });
    addEdge({
      source: `host:${owner.host.toLowerCase()}`,
      target: urlId,
      relation: 'links_to',
      metadata: { scope: external.relation },
    });
  }

  return {
    query: target,
    nodes: [...nodes.values()],
    edges: [...edges.values()],
    counts: { nodes: nodes.size, edges: edges.size },
  };
}
