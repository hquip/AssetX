import { describe, expect, it } from 'vitest';
import { pageButtons } from './pagination';

describe('visible catalogue page buttons', () => {
  it('shows every page for a small catalogue', () => {
    expect(pageButtons(1, 7)).toEqual([1, 2, 3, 4, 5, 6, 7]);
    expect(pageButtons(1, 0)).toEqual([1]);
  });
  it('keeps first/current/last accessible without thousands of DOM nodes', () => {
    expect(pageButtons(5000, 10000)).toEqual([1, 'gap', 4999, 5000, 5001, 'gap', 10000]);
    expect(pageButtons(1, 10000)).toEqual([1, 2, 'gap', 10000]);
    expect(pageButtons(10000, 10000)).toEqual([1, 'gap', 9999, 10000]);
  });
});
