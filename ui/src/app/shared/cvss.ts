import type { VulnerabilityListItem } from '../core/api.models';

type CvssFields = Pick<VulnerabilityListItem, 'severity' | 'cvss_score' | 'cvss_vector' | 'cvss_version'>;

/** True when the finding carries a known CVSS score (#408). */
export function hasCvssScore(v: Pick<CvssFields, 'cvss_score' | 'cvss_version'>): boolean {
  return v.cvss_score !== undefined && v.cvss_score !== null && (v.cvss_score > 0 || !!v.cvss_version);
}

/** Severity badge label: "9.8 · CRITICAL" when CVSS is known, else "CRITICAL". */
export function formatSeverityBadge(v: CvssFields): string {
  if (!hasCvssScore(v)) return v.severity;
  return `${v.cvss_score!.toFixed(1)} · ${v.severity}`;
}

/** Tooltip text for the CVSS vector and version (#408). */
export function cvssTooltip(v: CvssFields): string {
  if (!hasCvssScore(v)) return '';
  if (v.cvss_vector) {
    return `${v.cvss_version ? `CVSS ${v.cvss_version}: ` : 'CVSS: '}${v.cvss_vector}`;
  }
  return `${v.cvss_version ? `CVSS ${v.cvss_version}` : 'CVSS'}: ${v.cvss_score!.toFixed(1)}`;
}
