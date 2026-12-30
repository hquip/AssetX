// Keep visible page buttons bounded even for very large catalogues.
export function pageButtons(current: number, pages: number): Array<number | 'gap'> {
  const last = Math.max(1, Math.trunc(pages));
  const page = Math.max(1, Math.min(last, Math.trunc(current)));
  if (last <= 7) return Array.from({ length: last }, (_, i) => i + 1);
  const numbers = [...new Set([1, last, page - 1, page, page + 1]
    .filter((n) => n >= 1 && n <= last))].sort((a, b) => a - b);
  const result: Array<number | 'gap'> = [];
  numbers.forEach((n, i) => {
    if (i && n - numbers[i - 1] > 1) result.push('gap');
    result.push(n);
  });
  return result;
}
