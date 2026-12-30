/** Translate SQL syntax without interpreting data or quoted placeholders. */
export function translateSql(input: string): string {
  if (/^\s*PRAGMA\s+user_version\s*;?\s*$/i.test(input))
    return "SELECT COALESCE((SELECT value::int FROM assetx_meta WHERE key='user_version'),1) AS user_version";
  if (/^\s*PRAGMA\s+data_version\s*;?\s*$/i.test(input))
    return 'SELECT txid_current() AS data_version';
  let out = '',
    normal = '',
    param = 0,
    ignore = false;
  const flush = () => {
    ignore ||= /\bINSERT\s+OR\s+IGNORE\b/i.test(normal);
    out += normal
      .replace(/\s+INDEXED\s+BY\s+\w+/gi, '')
      .replace(/CROSS JOIN (\w+\s+\w+)\s+ON\b/gi, 'JOIN $1 ON')
      .replace(/([\w.]+)\s*=\s*\?\s+COLLATE\s+NOCASE/gi, 'lower($1)=lower(?)')
      .replace(/([\w.]+)\s+COLLATE\s+NOCASE/gi, 'lower($1)')
      .replace(/\bIS\s+NOT\s+\?/gi, 'IS DISTINCT FROM ?')
      .replace(/\bIS\s+\?/gi, 'IS NOT DISTINCT FROM ?')
      .replace(/\bLIKE\b/gi, 'ILIKE')
      .replace(/\bINSERT\s+OR\s+IGNORE\s+INTO/gi, 'INSERT INTO')
      .replace(/\bDESC\b(?!\s+NULLS)/gi, 'DESC NULLS LAST')
      .replace(/\bASC\b(?!\s+NULLS)/gi, 'ASC NULLS FIRST')
      .replace(/\?/g, () => `$${++param}`);
    normal = '';
  };
  for (let i = 0; i < input.length; i++) {
    const c = input[i],
      n = input[i + 1];
    if (c === "'" || c === '"') {
      flush();
      out += c;
      const quote = c;
      while (++i < input.length) {
        out += input[i];
        if (input[i] === quote) {
          if (input[i + 1] === quote) out += input[++i];
          else break;
        }
      }
    } else if (c === '-' && n === '-') {
      flush();
      while (i < input.length && input[i] !== '\n') out += input[i++];
      if (i < input.length) out += '\n';
    } else if (c === '/' && n === '*') {
      flush();
      out += '/*';
      i += 2;
      while (i < input.length) {
        if (input[i] === '*' && input[i + 1] === '/') {
          out += '*/';
          i++;
          break;
        }
        out += input[i++];
      }
    } else if (c === '$' && /^\$(?:[A-Za-z_]\w*)?\$/.test(input.slice(i))) {
      flush();
      const tag = /^\$(?:[A-Za-z_]\w*)?\$/.exec(input.slice(i))![0];
      const end = input.indexOf(tag, i + tag.length);
      if (end < 0) throw new Error('Unterminated SQL dollar quote');
      out += input.slice(i, end + tag.length);
      i = end + tag.length - 1;
    } else normal += c;
  }
  flush();
  if (ignore && !/\bON\s+CONFLICT\b/i.test(out))
    out = out.replace(/;\s*$/, '') + ' ON CONFLICT DO NOTHING';
  return out;
}
