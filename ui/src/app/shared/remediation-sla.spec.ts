import { dueBadgeClass, dueBadgeTitle, formatDueRelative, formatRemediationStatus, showDueBadge } from './remediation-sla';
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
    expect(dueBadgeClass({ ...base, sla_status: 'overdue', days_remaining: -3 })).toBe('sla-overdue');
    expect(dueBadgeClass({ ...base, sla_status: 'open', days_remaining: 4 })).toBe('sla-soon');
    expect(dueBadgeClass({ ...base, sla_status: 'open', days_remaining: 20 })).toBe('sla-ok');
    // Fixed / not_affected / mitigated findings must never show a red overdue badge even if paused_by_vex_status is empty.
    expect(dueBadgeClass({ ...base, sla_status: 'fixed', days_remaining: -10 })).toBe('sla-ok');
    expect(dueBadgeClass({ ...base, sla_status: 'not_affected', days_remaining: -10 })).toBe('sla-ok');
    expect(dueBadgeClass({ ...base, sla_status: 'mitigated', days_remaining: -10 })).toBe('sla-ok');
    expect(showDueBadge({ ...base, sla_status: 'open', due_date: '2026-12-20', days_remaining: 4 })).toBe(true);
    expect(showDueBadge({ ...base, sla_status: 'fixed', due_date: '2026-12-01', days_remaining: -10 })).toBe(false);
    expect(showDueBadge({ ...base, sla_status: 'not_affected', due_date: '2026-12-01', days_remaining: -10 })).toBe(false);
    expect(showDueBadge({ ...base, sla_status: 'mitigated', due_date: '2026-12-01', days_remaining: -10 })).toBe(false);
  });

  it('identifies a KEV deadline in the due badge tooltip', () => {
    const base = { vuln_id: 'CVE-1', severity: 'HIGH', purl: 'pkg:npm/a@1', due_date: '2026-12-20' } as VulnerabilityListItem;
    expect(dueBadgeTitle({ ...base, due_date_source: 'kev' })).toBe('Target due date: 2026-12-20 (KEV deadline, earlier than SLA target)');
    expect(dueBadgeTitle({ ...base, due_date_source: 'sla' })).toBe('Target due date: 2026-12-20');
  });
});

