import { dueBadgeClass, formatDueRelative, formatRemediationStatus } from './remediation-sla';
import { VulnerabilityListItem } from '../core/api.models';

describe('remediation-sla helpers', () => {
  it('formats relative due dates', () => {
    expect(formatDueRelative(undefined)).toBe('');
    expect(formatDueRelative(5)).toBe('in 5 days');
    expect(formatDueRelative(1)).toBe('in 1 day');
    expect(formatDueRelative(0)).toBe('due today');
    expect(formatDueRelative(-1)).toBe('1 day overdue');
    expect(formatDueRelative(-12)).toBe('12 days overdue');
  });

  it('formats remediation statuses', () => {
    expect(formatRemediationStatus('overdue')).toBe('Overdue');
    expect(formatRemediationStatus('in_progress')).toBe('In progress');
    expect(formatRemediationStatus('not_affected')).toBe('Not affected');
    expect(formatRemediationStatus('open')).toBe('Open');
    expect(formatRemediationStatus(undefined)).toBe('');
  });

  it('picks SLA badge class from status and remaining days', () => {
    const base = { vuln_id: 'CVE-1', severity: 'HIGH', purl: 'pkg:npm/a@1' } as VulnerabilityListItem;
    expect(dueBadgeClass({ ...base, remediation_status: 'overdue', days_remaining: -3 })).toBe('sla-overdue');
    expect(dueBadgeClass({ ...base, remediation_status: 'open', days_remaining: 4 })).toBe('sla-soon');
    expect(dueBadgeClass({ ...base, remediation_status: 'open', days_remaining: 20 })).toBe('sla-ok');
  });
});

