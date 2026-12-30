import { describe, expect, it } from 'vitest';
import { regexSummary } from './Rules';

describe('rule presentation helpers', () => {
  it('keeps short regex values readable and marks empty values', () => {
    expect(regexSummary('  (token=.+)  ')).toBe('(token=.+)');
    expect(regexSummary('   ')).toBe('—');
  });

  it('collapses whitespace and bounds long regex summaries', () => {
    const summary = regexSummary(`prefix\n${'x'.repeat(200)}`, 32);
    expect(summary).toHaveLength(32);
    expect(summary.startsWith('prefix ')).toBe(true);
    expect(summary.endsWith('…')).toBe(true);
  });
});
