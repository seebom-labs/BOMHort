import { NotEvaluatedCounts, NotEvaluatedReason } from '../core/api.models';

/**
 * Why no advisory source evaluates a component (#634), in words. A component
 * with one of these reasons has no findings because nothing was checked, not
 * because it is clean.
 */
export const NOT_EVALUATED_LABELS: Record<NotEvaluatedReason, string> = {
  no_purl: 'no PURL to look up',
  generic_purl: 'generic PURL, no ecosystem',
  no_ecosystem: 'no advisory source for this PURL type',
};

const ORDER: NotEvaluatedReason[] = ['generic_purl', 'no_ecosystem', 'no_purl'];

/** Total of the per-reason counts; 0 when the server sent none. */
export function notEvaluatedTotal(counts: NotEvaluatedCounts | undefined): number {
  return ORDER.reduce((sum, r) => sum + (counts?.[r] ?? 0), 0);
}

/** One line per reason with a count, for a tooltip. */
export function notEvaluatedSummary(counts: NotEvaluatedCounts | undefined): string {
  return ORDER.filter((r) => counts?.[r])
    .map((r) => `${counts![r]}: ${NOT_EVALUATED_LABELS[r]}`)
    .join('\n');
}

/** Tooltip for one component's reason. */
export function notEvaluatedTitle(reason: NotEvaluatedReason): string {
  return `No advisory source evaluates this component (${NOT_EVALUATED_LABELS[reason]}). Zero vulnerabilities here does not mean clean.`;
}
