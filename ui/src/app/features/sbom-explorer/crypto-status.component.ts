import { ChangeDetectionStrategy, Component, Input } from '@angular/core';
import { CommonModule } from '@angular/common';

@Component({
  selector: 'app-crypto-status',
  standalone: true,
  imports: [CommonModule],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <span class="crypto-status" [title]="inspected
      ? 'Declared cryptographic assets; zero does not establish completeness'
      : 'This document has not been inspected for cryptographic assets'">
      <ng-container *ngIf="inspected; else notInspected">
        Crypto inspected: <ng-container *ngIf="count !== undefined; else unknownCount">{{ count | number }} assets</ng-container>
        <ng-template #unknownCount>asset count unavailable</ng-template>
      </ng-container>
      <ng-template #notInspected>Crypto not inspected</ng-template>
    </span>
  `,
  styles: [`
    .crypto-status {
      display: inline-block; white-space: nowrap; padding: 2px 6px; border-radius: 2px;
      background: var(--status-info-bg); color: var(--text-secondary); font-size: 0.7rem;
    }
  `],
})
export class CryptoStatusComponent {
  @Input() inspected?: boolean;
  @Input() count?: number;
}
