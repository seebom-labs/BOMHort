/**
 * Wording for the local OSV snapshot status (GET /osv/status, #547).
 *
 * The incomplete reasons are defined in backend/internal/advisory/local.go
 * and internal/osvsnapshot; the docs page "Local OSV Scanning" lists them too.
 */
import { OSVStatus } from '../core/api.models';

export type OSVLevel = 'ok' | 'warning' | 'error';

export interface OSVSummary {
  level: OSVLevel;
  label: string;
  text: string;
  /** Longer detail for a tooltip, such as the sync error. */
  detail: string;
}

const REASON_LABELS: Record<string, string> = {
  'unsupported-ecosystem': 'no OSV ecosystem',
  'unsupported-identity': 'distro identity not supported (Red Hat)',
  'vendor-build': "vendor build under a distro's name",
  'missing-release': 'distro release unknown',
  'missing-version': 'no version',
  'invalid-version': 'unreadable version',
  'unsupported-range': 'range BOMHort cannot evaluate',
  'ecosystem-not-in-snapshot': 'ecosystem not in the snapshot',
};

export function osvReasonLabel(reason: string): string {
  return REASON_LABELS[reason] ?? reason;
}

/** "45 s", "12 min", "5 h", "3 d". */
export function formatAge(seconds: number): string {
  if (seconds < 90) return `${Math.max(0, Math.round(seconds))} s`;
  if (seconds < 90 * 60) return `${Math.round(seconds / 60)} min`;
  if (seconds < 36 * 3600) return `${Math.round(seconds / 3600)} h`;
  return `${Math.round(seconds / 86400)} d`;
}

/** Summary of a local-mode status; null in remote mode, where there is nothing to report. */
export function osvSummary(s: OSVStatus): OSVSummary | null {
  if (s.mode !== 'local') return null;
  const snap = s.snapshot;
  const age = s.age_seconds !== undefined ? formatAge(s.age_seconds) : 'an unknown time';
  const scope = snap ? (snap.global ? 'all ecosystems' : snap.ecosystems.join(', ') || 'no ecosystems') : '';
  const cov = s.coverage;
  const reasons = cov
    ? Object.entries(cov.reasons)
        .sort((a, b) => b[1] - a[1])
        .map(([r, n]) => `${n} ${osvReasonLabel(r)}`)
        .join(', ')
    : '';

  switch (s.state) {
    case 'missing':
      return {
        level: 'error',
        label: 'No OSV snapshot',
        text: 'Local OSV mode is on, but no snapshot has been synced yet: vulnerabilities are not evaluated until the CVE refresher syncs one.',
        detail: s.sync?.last_error ?? '',
      };
    case 'sync_failed':
      return {
        level: 'error',
        label: 'OSV sync failed',
        text: `The last snapshot sync failed. Findings come from snapshot ${snap?.id}, last confirmed current ${age} ago.`,
        detail: s.sync?.last_error ?? '',
      };
    case 'stale':
      return {
        level: 'warning',
        label: 'OSV snapshot stale',
        text: `Snapshot ${snap?.id} (${scope}) was last confirmed current ${age} ago, longer than the configured ${formatAge(s.max_age_seconds ?? 0)}.`,
        detail: '',
      };
    case 'incomplete':
      return {
        level: 'warning',
        label: 'Incomplete evaluation',
        text: `${cov?.incomplete} of ${cov?.checked} packages could not be evaluated against snapshot ${snap?.id}, so they are not known to be clean.`,
        detail: reasons,
      };
    default:
      return {
        level: 'ok',
        label: 'Local OSV',
        text: `Vulnerabilities are evaluated locally against snapshot ${snap?.id} (${scope}), confirmed current ${age} ago.`,
        detail: '',
      };
  }
}
