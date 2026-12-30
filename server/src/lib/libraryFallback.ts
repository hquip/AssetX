/** A URL shared by multiple hosts must still count as an external URL for
 * each host. Subtract only URLs exclusively owned by the current host. This
 * scans each requested root domain once, rather than once per page row. */
export function externalFallbackSql(primaryJoinSql: string): string {
  return `,
  representatives AS MATERIALIZED (
    SELECT g.host,p.domain FROM page g ${primaryJoinSql}
  ), domains AS (SELECT DISTINCT domain FROM representatives WHERE domain IS NOT NULL),
  asset_urls AS MATERIALIZED (
    SELECT d.domain,ex.host,ex.url FROM domains d CROSS JOIN LATERAL (
      SELECT ex.host,ex.url FROM assets_visible ex WHERE ex.domain=d.domain
      AND ex.url IS NOT NULL AND ex.host IS NOT NULL AND ${domainUrlCoverPredicate('ex')} OFFSET 0
    ) ex
    UNION ALL
    SELECT d.domain,ex.host,ex.url FROM domains d CROSS JOIN LATERAL (
      SELECT ex.host,ex.url FROM assets_visible ex WHERE ex.domain=d.domain
      AND ex.url IS NOT NULL AND ex.host IS NOT NULL AND ${domainUrlTailPredicate('ex')} OFFSET 0
    ) ex
  ), domain_urls AS MATERIALIZED (
    SELECT ex.domain COLLATE "C" AS domain,ex.url COLLATE "C" AS url,
      COUNT(DISTINCT ex.host COLLATE "C") AS owner_count,MIN(ex.host COLLATE "C") AS only_host
    FROM asset_urls ex
    GROUP BY ex.domain COLLATE "C",ex.url COLLATE "C"
  ), totals AS (SELECT domain,COUNT(*) AS total FROM domain_urls GROUP BY domain),
  exclusive_urls AS (
    SELECT domain,only_host,COUNT(*) AS amount FROM domain_urls
    WHERE owner_count=1 GROUP BY domain,only_host
  )
  SELECT r.host AS host,COALESCE(t.total,0)-COALESCE(e.amount,0) AS c
  FROM representatives r LEFT JOIN totals t ON t.domain=r.domain
  LEFT JOIN exclusive_urls e ON e.domain=r.domain AND e.only_host=r.host`;
}

// Keep the bounded index tuple below PostgreSQL's B-tree item limit. Long URLs
// and unusual names are read through a second indexed branch, never discarded.
export function domainUrlCoverPredicate(alias=''): string {
  const p=alias?alias+'.':'';
  return `octet_length(${p}url)<=1400 AND octet_length(${p}host)<=512 AND octet_length(${p}domain)<=253`;
}
export function domainUrlTailPredicate(alias=''): string {
  const p=alias?alias+'.':'';
  return `(octet_length(${p}url)>1400 OR octet_length(${p}host)>512 OR octet_length(${p}domain)>253)`;
}
