/** The global counter must never be used for a filtered or SRC-limited view. */
export function canUseGlobalAssetCount(where: string, params: readonly unknown[]): boolean {
  return params.length === 0 && /^1=1(?:\s+AND\s+1=1)*$/i.test(where.trim());
}
