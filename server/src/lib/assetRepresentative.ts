// Keep the index expression and the representative lookup identical. A host's
// display asset is a real page first, then risk, title, URL, healthy status,
// recency and id. The host's displayed risk still comes from the host aggregate.
const NON_PRIMARY_EXTS = [
  '.js',
  '.mjs',
  '.css',
  '.png',
  '.jpg',
  '.jpeg',
  '.gif',
  '.webp',
  '.bmp',
  '.ico',
  '.svg',
  '.woff',
  '.woff2',
  '.ttf',
  '.otf',
  '.eot',
  '.map',
];

export function primaryAssetOrderSql(alias = ''): string {
  const column = (name: string) => (alias ? `${alias}.${name}` : name);
  const url = column('url');
  const path = `CASE WHEN instr(${url},'?')>0 THEN substr(${url},1,instr(${url},'?')-1) ELSE ${url} END`;
  const isFile = NON_PRIMARY_EXTS.map((ext) => `${path} LIKE '%${ext}'`).join(' OR ');
  return `CASE WHEN ${url} IS NULL THEN 1 WHEN ${isFile} THEN 0 ELSE 1 END DESC,
    CASE ${column('risk')} WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END DESC,
    CASE WHEN ${column('title')} IS NOT NULL AND trim(${column('title')})<>'' THEN 1 ELSE 0 END DESC,
    CASE WHEN ${url} IS NOT NULL THEN 1 ELSE 0 END DESC,
    CASE WHEN ${column('status_code')} BETWEEN 200 AND 399 THEN 1 ELSE 0 END DESC,
    ${column('last_seen')} DESC, ${column('id')} DESC`;
}

export const PRIMARY_ASSET_INDEX_NAME = 'idx_assets_primary_choice';
export const PRIMARY_ASSET_INDEX_SQL = `CREATE INDEX IF NOT EXISTS ${PRIMARY_ASSET_INDEX_NAME}
  ON assets(host, ${primaryAssetOrderSql()});`;
