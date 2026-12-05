import { ChangeDetectionStrategy, Component, Input } from '@angular/core';
import { CommonModule } from '@angular/common';
import type { SSVCDecision, SSVCExploitation } from '../../core/api.models';

export interface SSVCInfo {
  ssvc_exploitation?: SSVCExploitation | string;
  ssvc_automatable?: string;
  ssvc_technical_impact?: string;
  ssvc_decision?: SSVCDecision | string;
  ssvc_timestamp?: string;
}

export interface SSVCDisplay {
  label: string;
  tierClass: string;
  title: string;
}

/**
 * Formats SSVC decision points and timestamp into a concise badge label,
 * CSS class suffix, and tooltip string. Returns null when no SSVC data exists.
 */
export function formatSSVC(info: SSVCInfo | null | undefined): SSVCDisplay | null {
  if (!info) return null;
  const exp = info.ssvc_exploitation?.trim();
  const auto = info.ssvc_automatable?.trim();
  const ti = info.ssvc_technical_impact?.trim();
  const dec = info.ssvc_decision?.trim();
  if (!exp && !auto && !ti && !dec) return null;

  const label = dec || exp || '';
  const tierClass = decisionClass(dec, exp);

  const details: string[] = [];
  if (dec) details.push(`Decision: ${dec}`);
  if (exp) details.push(`Exploitation: ${exp}`);
  if (auto) details.push(`Automatable: ${auto}`);
  if (ti) details.push(`Technical Impact: ${ti}`);
  if (info.ssvc_timestamp) details.push(`Assessed: ${info.ssvc_timestamp}`);

  return {
    label,
    tierClass,
    title: `SSVC (${details.join(' · ')})`,
  };
}

function decisionClass(decision?: string, exploitation?: string): string {
  switch (decision) {
    case 'Act':
      return 'ssvc-act';
    case 'Attend':
      return 'ssvc-attend';
    case 'Track*':
      return 'ssvc-track-star';
    case 'Track':
      return 'ssvc-track';
  }
  switch (exploitation) {
    case 'active':
      return 'ssvc-act';
    case 'poc':
      return 'ssvc-track-star';
    default:
      return 'ssvc-track';
  }
}

/**
 * Displays CISA SSVC triage outcome and timestamp from cvelistV5 ADP containers.
 * Renders nothing when no SSVC assessment is attached to the finding.
 */
@Component({
  selector: 'app-ssvc-badge',
  standalone: true,
  imports: [CommonModule],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <span *ngIf="display as d" class="ssvc-badge" [class]="'ssvc-badge ' + d.tierClass" [title]="d.title">
      SSVC: {{ d.label }}
    </span>
  `,
  styles: [`
    .ssvc-badge {
      display: inline-flex; align-items: center; padding: 1px 6px; border-radius: 2px;
      font-size: 0.65rem; font-weight: 600; line-height: 1.4; white-space: nowrap;
      border: 1px solid transparent; vertical-align: middle;
    }
    .ssvc-act {
      background: var(--severity-critical-bg); color: var(--severity-critical);
      border-color: var(--severity-critical);
    }
    .ssvc-attend {
      background: var(--severity-high-bg); color: var(--severity-high);
      border-color: var(--severity-high);
    }
    .ssvc-track-star {
      background: var(--severity-high-bg); color: var(--status-warning);
      border-color: var(--border);
    }
    .ssvc-track {
      background: var(--bg); color: var(--text-secondary);
      border-color: var(--border);
    }
  `],
})
export class SsvcBadgeComponent {
  @Input({ required: true }) vuln!: SSVCInfo;

  get display(): SSVCDisplay | null { return formatSSVC(this.vuln); }
}
