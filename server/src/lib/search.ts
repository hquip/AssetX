// 高级搜索语法解析：title:"管理" AND status:200 source:fofa type:web risk:high host:jd.com
// 裸关键词 → 模糊匹配 host/url/title/domain/ip

const FIELD: Record<string, string> = {
  title: 'title',
  host: 'host',
  domain: 'domain',
  ip: 'ip',
  url: 'url',
  source: 'source',
  type: 'type',
  risk: 'risk',
  status: 'status_code',
  code: 'status_code',
  server: 'server',
  org: 'org',
  port: 'port',
  icp: 'icp',
  tag: 'tags',
  tags: 'tags',
  framework: 'frameworks',
  fw: 'frameworks',
  cname: 'cname',
  asn: 'asn',
  country: 'country',
  city: 'city',
};
const NUM = new Set(['status_code', 'port']);
const EXACT = new Set(['type', 'risk']);
const INDEXED_SEARCH = new Set(['host', 'url', 'title', 'domain', 'ip']);

export function buildWhere(q: string, alias = ''): { where: string; params: any[] } {
  const pfx = alias ? alias.replace(/\.$/, '') + '.' : '';
  const groups: Array<{ clauses: string[]; params: any[] }> = [{ clauses: [], params: [] }];
  let group = groups[0];
  const searchText = `assetx_search_text(${pfx}host,${pfx}url,${pfx}title,${pfx}domain,${pfx}ip)`;
  // Patterns without a usable trigram cannot seek in GIN. Keep their original
  // predicate instead of forcing an additional full index scan.
  const hasTrigram = (value: string) => /[\p{L}\p{N}]{3}/u.test(value);

  const pushFree = (v: string) => {
    const indexed = hasTrigram(v);
    group.clauses.push(
      `(${indexed ? `${searchText} LIKE ? ESCAPE '\\' AND (` : ''}${pfx}host LIKE ? ESCAPE '\\' OR ${pfx}url LIKE ? ESCAPE '\\' OR ${pfx}title LIKE ? ESCAPE '\\' OR ${pfx}domain LIKE ? ESCAPE '\\' OR ${pfx}ip LIKE ? ESCAPE '\\'${indexed ? ')' : ''})`,
    );
    const p = likeValue(v);
    if (indexed) group.params.push(p);
    group.params.push(p, p, p, p, p);
  };

  if (q && q.trim()) {
    const re = /(\w+):"([^"]*)"|(\w+):(\S+)|"([^"]+)"|(\S+)/g;
    let m: RegExpExecArray | null;
    while ((m = re.exec(q))) {
      let field: string | null;
      let val: string;
      if (m[1] != null) {
        field = m[1];
        val = m[2];
      } else if (m[3] != null) {
        field = m[3];
        val = m[4];
      } else if (m[5] != null) {
        field = null;
        val = m[5];
      } else {
        field = null;
        val = m[6];
      }

      if (!field && /^AND$/i.test(val)) continue;
      if (!field && /^OR$/i.test(val)) {
        if (group.clauses.length) {
          group = { clauses: [], params: [] };
          groups.push(group);
        }
        continue;
      }

      if (field) {
        const col = FIELD[field.toLowerCase()];
        if (!col) {
          pushFree(val);
          continue;
        }
        if (NUM.has(col)) {
          const valueNumber = Number(val);
          if (!Number.isFinite(valueNumber)) {
            throw Object.assign(new Error(`${field} must be a number`), { statusCode: 400 });
          }
          group.clauses.push(`${pfx}${col}=?`);
          group.params.push(valueNumber);
        } else if (EXACT.has(col)) {
          group.clauses.push(`${pfx}${col}=?`);
          group.params.push(val.toLowerCase());
        } else {
          if (INDEXED_SEARCH.has(col) && hasTrigram(val)) {
            group.clauses.push(
              `(${searchText} LIKE ? ESCAPE '\\' AND ${pfx}${col} LIKE ? ESCAPE '\\')`,
            );
            group.params.push(likeValue(val));
          } else {
            group.clauses.push(`${pfx}${col} LIKE ? ESCAPE '\\'`);
          }
          group.params.push(likeValue(val));
        }
      } else {
        pushFree(val);
      }
    }
  }

  const populated = groups.filter((x) => x.clauses.length);
  if (!populated.length) return { where: '1=1', params: [] };
  // 外层这对括号不能省：调用方(assetFilters)会把这段和 type/vendor_id/status 等条件用 AND 拼起来，
  // 而 SQL 里 AND 的优先级高于 OR —— 没括号时 "A OR B OR C AND type=?" 实际被解析成
  // "A OR B OR (C AND type=?)"，筛选条件只落在最后一个 OR 分支上：既返回了不该返回的资产
  // (实测某次筛 vendor_id=102 的 50 行里 47 行是别的厂商)，又让 SQLite 用不上 vendor_id/type
  // 索引、退化成全表扫(同一条 total 2097ms -> 27ms)。
  return {
    where: `(${populated.map((x) => `(${x.clauses.join(' AND ')})`).join(' OR ')})`,
    params: populated.flatMap((x) => x.params),
  };
}

function likeValue(value: string): string {
  return `%${value.replace(/[\\%_]/g, '\\$&')}%`;
}
