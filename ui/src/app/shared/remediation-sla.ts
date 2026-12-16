import { RemediationStatus, VulnerabilityListItem } from '../core/api.models';

export const REMEDIATION_STATUS_FILTERS: { value: '' | RemediationStatus; label: string }[] = [
  { value: '', label: 'All statuses' },
  { value: 'overdue', label: 'Overdue' },
  { value: 'open', label: 'Open' },
  { value: 'in_progress', label: 'In progress' },
  { value: 'fixed', label: 'Fixed' },
  { value: 'not_affected', label: 'Not affected' },
];

export function formatDueRelative(daysRemaining?: number): string {
  if (daysRemaining === undefined || daysRemaining === null) {
    return '';
  }
  if (daysRemaining < 0) {
    const overdue = Math.abs(daysRemaining);
    return overdue === 1 ? '1 day overdue' : `${overdue} days overdue`;
  }
  if (daysRemaining === 0) {
    return 'due today';
  }
  return daysRemaining === 1 ? 'in 1 day' : `in ${daysRemaining} days`;
}

export function formatRemediationStatus(status?: string): string {
  switch (status) {
    case 'overdue':
      return 'Overdue';
    case 'in_progress':
      return 'In progress';
    case 'not_affected':
      return 'Not affected';
    case 'fixed':
      return 'Fixed';
    case 'mitigated':
      return 'Mitigated';
    case 'open':
      return 'Open';
    default:
      return '';
  }
}

const TERMINAL_SLA_STATUSES = new Set(['fixed', 'not_affected', 'mitigated']);

/** Whether the relative SLA due badge should be shown for a finding. */
export function showDueBadge(v: VulnerabilityListItem): boolean {
  if (!v.due_date || v.days_remaining === undefined || v.days_remaining === null) {
    return false;
  }
  return !TERMINAL_SLA_STATUSES.has(v.sla_status ?? '');
}

export function dueBadgeClass(v: VulnerabilityListItem): string {
  if (TERMINAL_SLA_STATUSES.has(v.sla_status ?? '')) {
    return 'sla-ok';
  }
  if (v.sla_status === 'overdue' || (v.days_remaining !== undefined && v.days_remaining < 0)) {
    return 'sla-overdue';
  }
  if (v.days_remaining !== undefined && v.days_remaining <= 7) {
    return 'sla-soon';
  }
  return 'sla-ok';
}

export function dueBadgeTitle(v: VulnerabilityListItem): string {
  const source = v.due_date_source === 'kev' ? ' (KEV deadline, earlier than SLA target)' : '';
  return `Target due date: ${v.due_date}${source}`;
}

