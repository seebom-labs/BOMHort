import { ChangeDetectionStrategy, Component, Input } from '@angular/core';
import { CommonModule } from '@angular/common';

export interface SsvcInfo {
  ssvc_exploitation?: string;
  ssvc_automatable?: string;
  ssvc_technical_impact?: string;
  ssvc_timestamp?: string;
}

export function ssvcTooltip(info: SsvcInfo | null | undefined): string {
  if (!info?.ssvc_exploitation) return '';
  const parts = [`SSVC Exploitation: ${info.ssvc_exploitation}`];
  if (info.ssvc_automatable) parts.push(`Automatable: ${info.ssvc_automatable}`);
  if (info.ssvc_technical_impact) parts.push(`Technical Impact: ${info.ssvc_technical_impact}`);
  if (info.ssvc_timestamp) parts.push(`Updated: ${info.ssvc_timestamp}`);
  return parts.join(' | ');
}

@Component({
  selector: 'app-ssvc-badge',
  standalone: true,
  imports: [CommonModule],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <span *ngIf="vuln?.ssvc_exploitation"
          class="ssvc-badge"
          [class]="'ssvc-badge ssvc-' + vuln!.ssvc_exploitation"
          [title]="tooltip">
      SSVC: {{ vuln!.ssvc_exploitation }}
    </span>
  `,
  styles: [`
    .ssvc-badge {
      display: inline-flex;
      align-items: center;
      padding: 1px 6px;
      border-radius: 3px;
      font-size: 0.65rem;
      font-weight: 700;
      text-transform: uppercase;
      letter-spacing: 0.03em;
      white-space: nowrap;
      vertical-align: middle;
      background: var(--surface-subtle, rgba(128, 128, 128, 0.12));
      color: var(--text-muted, #6b7280);
    }
    .ssvc-active {
      background: var(--severity-critical-bg, rgba(220, 38, 38, 0.14));
      color: var(--severity-critical, #dc2626);
    }
    .ssvc-poc {
      background: var(--severity-high-bg, rgba(234, 88, 12, 0.14));
      color: var(--severity-high, #ea580c);
    }
    .ssvc-none, .ssvc-unreported {
      background: var(--surface-subtle, rgba(128, 128, 128, 0.12));
      color: var(--text-muted, #6b7280);
    }
  `],
})
export class SsvcBadgeComponent {
  @Input() vuln: SsvcInfo | null | undefined = null;

  get tooltip(): string {
    return ssvcTooltip(this.vuln);
  }
}
