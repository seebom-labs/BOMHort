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

export function dueBadgeClass(v: VulnerabilityListItem): string {
  if (v.remediation_status === 'overdue' || (v.days_remaining !== undefined && v.days_remaining < 0)) {
    return 'sla-overdue';
  }
  if (v.days_remaining !== undefined && v.days_remaining <= 7) {
    return 'sla-soon';
  }
  return 'sla-ok';
}

