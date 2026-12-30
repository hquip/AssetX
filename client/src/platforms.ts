export const SRC_PLATFORMS = [
  'HackerOne', 'Bugcrowd', 'Intigriti', 'YesWeHack', 'Immunefi', 'Synack', 'HackenProof', '其他',
] as const;

export function platformLabel(value?: string | null) {
  return value?.trim() || '未分类';
}
