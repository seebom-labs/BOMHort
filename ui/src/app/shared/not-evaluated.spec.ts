import { describe, it, expect } from 'vitest';
import { notEvaluatedSummary, notEvaluatedTitle, notEvaluatedTotal } from './not-evaluated';

describe('not-evaluated (#634)', () => {
  it('totals the reasons and tolerates a server that sends none', () => {
    expect(notEvaluatedTotal({ generic_purl: 2, no_purl: 1, no_ecosystem: 4 })).toBe(7);
    expect(notEvaluatedTotal({})).toBe(0);
    expect(notEvaluatedTotal(undefined)).toBe(0);
  });

  it('lists only the reasons with a count, generic first', () => {
    expect(notEvaluatedSummary({ no_purl: 1, generic_purl: 2 })).toBe('2: generic PURL, no ecosystem\n1: no PURL to look up');
    expect(notEvaluatedSummary({ no_ecosystem: 0 })).toBe('');
  });

  it('says a zero count is not clean', () => {
    expect(notEvaluatedTitle('no_ecosystem')).toContain('does not mean clean');
  });
});
