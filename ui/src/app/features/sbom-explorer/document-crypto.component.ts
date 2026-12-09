import { ChangeDetectionStrategy, Component, Input, OnChanges } from '@angular/core';
import { CommonModule } from '@angular/common';
import { ScrollingModule } from '@angular/cdk/scrolling';
import { CryptoAsset, CryptoDocument } from '../../core/crypto.models';
import { CryptoLabelPipe } from '../crypto/crypto-label.pipe';

@Component({
  selector: 'app-document-crypto',
  standalone: true,
  imports: [CommonModule, ScrollingModule, CryptoLabelPipe],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <h2>Declared cryptography</h2>
    <p class="notice">Only assets declared in this document are shown. They do not prove runtime use,
      safety or post-quantum readiness; an empty or incomplete document does not establish absence.</p>
    <p *ngIf="!document.inspected" class="empty">This document has not been inspected for cryptographic assets.</p>
    <p *ngIf="document.inspected && !document.total" class="empty">No cryptographic assets were declared in this document.</p>
    <ng-container *ngIf="document.total">
      <p>{{ document.total | number }} declared assets. Select an asset to inspect its metadata.</p>
      <section *ngIf="selected as asset" aria-label="Cryptographic asset details">
        <h3>Declared metadata: {{ asset.name }}</h3>
        <button type="button" (click)="selected = null">Close details</button>
        <pre tabindex="0">{{ asset | json }}</pre>
      </section>
      <cdk-virtual-scroll-viewport itemSize="128" class="assets"
        [style.height.px]="(document.data.length > 4 ? 4 : document.data.length) * 128"
        aria-label="Declared cryptographic assets">
        <article *cdkVirtualFor="let asset of document.data" class="asset" tabindex="0">
          <div class="asset-heading">
            <strong>{{ asset.name }}</strong>
            <span class="badge" [attr.data-class]="asset.quantum_class">{{ asset.quantum_class | cryptoLabel }}</span>
            <button type="button" (click)="selected = asset">Asset details</button>
          </div>
          <div>{{ asset.properties.assetType || 'Unknown type' }}
            <span *ngIf="asset.properties.algorithmProperties as algorithm">
              {{ algorithm.primitive }} {{ algorithm.parameterSetIdentifier }} {{ algorithm.curve }}
            </span>
          </div>
          <div *ngIf="asset.used_by_components?.length">Named references:
            <span *ngFor="let component of asset.used_by_components">{{ component.name }} ({{ component.ref }}) </span>
          </div>
          <div *ngIf="asset.used_by_refs?.length">Referenced by: {{ asset.used_by_refs!.join(', ') }}</div>
          <div *ngFor="let suite of asset.suite_indicators">
            Suite {{ suite.name || '(unnamed)' }}:
            <span *ngFor="let class of suite.classes" class="badge" [attr.data-class]="class">{{ class | cryptoLabel }}</span>
            <span *ngIf="!suite.classes.length">no recognized algorithm references</span>
            <span *ngIf="suite.unresolved_refs"> · {{ suite.unresolved_refs }} unknown or ambiguous references</span>
          </div>
        </article>
      </cdk-virtual-scroll-viewport>
    </ng-container>
  `,
  styleUrls: ['../crypto/crypto.css'],
  styles: [`
    :host { padding: 16px; background: var(--surface); border: 1px solid var(--border); border-radius: var(--radius); }
    .notice { padding: 12px 16px; background: var(--status-info-bg); border-left: 3px solid var(--accent); }
    .assets { border: 1px solid var(--border); border-radius: var(--radius); }
    .asset { height: 128px; }
    .asset-heading { display: flex; align-items: center; flex-wrap: wrap; gap: 8px; }
    pre { max-height: 360px; overflow: auto; white-space: pre-wrap; overflow-wrap: anywhere; padding: 12px; background: var(--surface-alt); }
  `],
})
export class DocumentCryptoComponent implements OnChanges {
  @Input({ required: true }) document!: CryptoDocument;
  selected: CryptoAsset | null = null;

  ngOnChanges(): void {
    this.selected = null;
  }
}
