import { ChangeDetectionStrategy, Component, Input } from '@angular/core';
import { CommonModule } from '@angular/common';

/** KEV fields on a vulnerability finding (#410). */
export interface KevInfo {
  kev_listed?: boolean;
  kev_date_added?: string;
  kev_due_date?: string;
  kev_ransomware?: boolean;
  kev_required_action?: string;
  kev_sources?: string[];
}

export function kevBadgeLabel(info: KevInfo | null | undefined): string {
  if (!info?.kev_listed) return '';
  return info.kev_ransomware ? 'KEV · Ransomware' : 'KEV';
}

export function kevTooltip(info: KevInfo | null | undefined): string {
  if (!info?.kev_listed) return '';
  const parts: string[] = ['Known Exploited Vulnerability'];
  if (info.kev_sources?.length) {
    parts.push(`Sources: ${info.kev_sources.map((s) => s.toUpperCase()).join(', ')}`);
  }
  if (info.kev_ransomware) {
    parts.push('Known ransomware campaign use');
  }
  if (info.kev_date_added) {
    parts.push(`Added: ${info.kev_date_added}`);
  }
  if (info.kev_due_date) {
    parts.push(`Due: ${info.kev_due_date}`);
  }
  if (info.kev_required_action) {
    parts.push(info.kev_required_action);
  }
  return parts.join(' | ');
}

/**
 * Red "KEV" badge for findings listed in the CISA Known Exploited
 * Vulnerabilities catalogue, with a ransomware variant when known to be used
 * in ransomware campaigns. Renders nothing when not KEV-listed.
 */
@Component({
  selector: 'app-kev-badge',
  standalone: true,
  imports: [CommonModule],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <span
      *ngIf="vuln.kev_listed"
      class="kev-badge"
      [class.kev-ransomware]="vuln.kev_ransomware"
      [title]="tooltip"
    >{{ label }}</span>
  `,
  styles: [`
    .kev-badge {
      display: inline-flex;
      align-items: center;
      padding: 1px 6px;
      border-radius: 2px;
      font-size: 0.6rem;
      font-weight: 700;
      text-transform: uppercase;
      letter-spacing: 0.03em;
      white-space: nowrap;
      vertical-align: middle;
      background: var(--severity-critical, #dc2626);
      color: var(--surface, #ffffff);
    }
    .kev-badge.kev-ransomware {
      background: color-mix(in srgb, var(--severity-critical, #dc2626) 80%, #000000);
      box-shadow: inset 0 0 0 1px var(--severity-critical-bg, #fca5a5);
    }
  `],
})
export class KevBadgeComponent {
  @Input({ required: true }) vuln!: KevInfo;

  get label(): string {
    return kevBadgeLabel(this.vuln);
  }

  get tooltip(): string {
    return kevTooltip(this.vuln);
  }
}
