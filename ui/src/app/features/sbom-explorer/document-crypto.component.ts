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
    <p class="notice">Declarations do not prove runtime use, safety or post-quantum readiness; an empty or incomplete
      document does not establish absence. The document may contain both software and cryptographic information.</p>
    <p *ngIf="!document.inspected" class="empty">This document has not been inspected for cryptographic assets.</p>
    <p *ngIf="document.inspected && !document.total" class="empty">No cryptographic assets were declared in this document.</p>
    <section *ngIf="document.source as source" class="source" aria-label="Cryptography source metadata">
      <h3>Source-reported metadata</h3>
      <p *ngIf="source.timestamp">Timestamp: <time [attr.datetime]="source.timestamp">{{ source.timestamp }}</time></p>
      <p *ngIf="source.tools.length">Tools: <span *ngFor="let tool of source.tools; let last = last">{{ tool }}<span *ngIf="!last">, </span></span></p>
      <p *ngIf="source.description">{{ source.description }}</p>
    </section>
    <section *ngIf="document.inspected" class="endpoints" aria-labelledby="endpoint-evidence-title">
      <h3 id="endpoint-evidence-title">TLS endpoint probe evidence</h3>
      <p class="notice">Only explicit <code>tls:*</code> properties are probe-reported evidence. Supported groups are
        shown separately. Dependency links are document declarations, not observed runtime use. Probe values do
        not prove a live handshake or deployment. Class labels apply separately to a key-exchange group or
        authentication signature; they are not an overall readiness assessment.</p>
      <p *ngIf="!document.endpoints || (!document.endpoints.length && !document.source)">
        TLS endpoint evidence is unavailable in this stored snapshot; older snapshots may not preserve it. This is not evidence that no endpoints exist.
      </p>
      <p *ngIf="document.endpoints?.length === 0 && document.source">No supported TLS endpoint probe properties were found. Other properties may exist.</p>
      <ng-container *ngIf="document.endpoints?.length">
        <p>{{ document.endpoints!.length | number }} endpoint records
          <span *ngIf="document.endpoints_truncated">(endpoint evidence is truncated at BOMHort's extraction limit)</span>.
        </p>
        <cdk-virtual-scroll-viewport itemSize="320" class="endpoints-list"
          [style.height.px]="(document.endpoints!.length > 3 ? 3 : document.endpoints!.length) * 320"
          aria-label="TLS endpoint probe evidence">
          <article *cdkVirtualFor="let endpoint of document.endpoints" class="endpoint" tabindex="0"
            [attr.aria-label]="'TLS endpoint evidence for ' + (endpoint.name || 'unnamed endpoint')">
          <h4>{{ endpoint.name || 'Unnamed endpoint' }}</h4>
          <p *ngIf="endpoint.ref" class="endpoint-ref">Source reference: <code>{{ endpoint.ref }}</code></p>
          <p *ngIf="endpoint.ambiguous_ref" class="ambiguity" role="note">
            Reference is missing, duplicated, or invalid. The displayed endpoint name is source-reported and is not linked or approved.
          </p>
          <div class="probe-grid">
            <section aria-label="Default TLS probe properties">
              <h5>Default probe properties</h5>
              <dl>
                <dt>Key-exchange group</dt><dd>{{ endpoint.default_probe.group || 'Not reported' }}
                  <span class="badge" [attr.data-class]="endpoint.default_probe.group_class">Group classification: {{ endpoint.default_probe.group_class | cryptoLabel }}</span>
                </dd>
                <dt>Authentication signature</dt><dd>{{ endpoint.default_probe.signature || 'Not reported' }}
                  <span class="badge" [attr.data-class]="endpoint.default_probe.signature_class">Signature classification: {{ endpoint.default_probe.signature_class | cryptoLabel }}</span>
                </dd>
                <dt>Cipher suite</dt><dd>{{ endpoint.default_probe.cipher_suite || 'Not reported' }}</dd>
              </dl>
            </section>
            <section aria-label="TLS 1.2 probe properties">
              <h5>TLS 1.2 probe properties</h5>
              <dl>
                <dt>Key-exchange group</dt><dd>{{ endpoint.tls12_probe.group || 'Not reported' }}
                  <span class="badge" [attr.data-class]="endpoint.tls12_probe.group_class">Group classification: {{ endpoint.tls12_probe.group_class | cryptoLabel }}</span>
                </dd>
                <dt>Authentication signature</dt><dd>{{ endpoint.tls12_probe.signature || 'Not reported' }}
                  <span class="badge" [attr.data-class]="endpoint.tls12_probe.signature_class">Signature classification: {{ endpoint.tls12_probe.signature_class | cryptoLabel }}</span>
                </dd>
                <dt>Cipher suite</dt><dd>{{ endpoint.tls12_probe.cipher_suite || 'Not reported' }}</dd>
              </dl>
            </section>
          </div>
          <p><strong>TLS 1.3 source-reported accepted groups:</strong> {{ endpoint.tls13_accepted_groups.length ? endpoint.tls13_accepted_groups.join(', ') : 'Not reported' }}</p>
          <p><strong>TLS 1.2 source-reported accepted groups:</strong> {{ endpoint.tls12_accepted_groups.length ? endpoint.tls12_accepted_groups.join(', ') : 'Not reported' }}</p>
          <p *ngIf="endpoint.ambiguous_properties.length" class="ambiguity" role="note">
            <strong>Ambiguous properties:</strong> {{ endpoint.ambiguous_properties.join(', ') }}. No value was selected as evidence.
          </p>
          <p *ngIf="endpoint.dependency_refs.length"><strong>Declared dependency references:</strong> {{ endpoint.dependency_refs.join(', ') }}
            <span *ngIf="endpoint.dependency_refs_truncated"> (list truncated)</span>
          </p>
          <p *ngIf="!endpoint.dependency_refs.length">No resolvable dependency references available.</p>
          <p [ngSwitch]="endpoint.dependency_refs_status" role="note">
            <span *ngSwitchCase="'complete'">Dependency reference resolution: complete for the reported list.</span>
            <span *ngSwitchCase="'unreported'">Dependency references were not reported.</span>
            <span *ngSwitchCase="'incomplete'">Dependency reference resolution is incomplete; some references may be missing.</span>
            <span *ngSwitchDefault>Dependency reference resolution status is unknown.</span>
          </p>
          </article>
        </cdk-virtual-scroll-viewport>
      </ng-container>
    </section>
    <ng-container *ngIf="document.total">
      <p>{{ document.total | number }} declared assets. Select an asset to inspect its metadata.</p>
      <section *ngIf="selected as asset" aria-label="Cryptographic asset details">
        <h3>Declared metadata: {{ asset.name }}</h3>
        <button type="button" (click)="selected = null">Close details</button>
        <dl *ngIf="asset.properties.algorithmProperties as algorithm" class="asset-properties">
          <dt *ngIf="algorithm.primitive">Primitive</dt><dd *ngIf="algorithm.primitive">{{ algorithm.primitive }}</dd>
          <dt *ngIf="algorithm.parameterSetIdentifier">Parameter set</dt><dd *ngIf="algorithm.parameterSetIdentifier">{{ algorithm.parameterSetIdentifier }}</dd>
          <dt *ngIf="algorithm.curve || algorithm.ellipticCurve">Curve</dt><dd *ngIf="algorithm.curve || algorithm.ellipticCurve">{{ algorithm.curve || algorithm.ellipticCurve }}</dd>
          <dt *ngIf="algorithm.classicalSecurityLevel !== null && algorithm.classicalSecurityLevel !== undefined">Classical security strength (source-declared)</dt>
          <dd *ngIf="algorithm.classicalSecurityLevel !== null && algorithm.classicalSecurityLevel !== undefined">{{ algorithm.classicalSecurityLevel }} bits</dd>
          <dt *ngIf="algorithm.nistQuantumSecurityLevel !== null && algorithm.nistQuantumSecurityLevel !== undefined">NIST quantum security category (source-declared; not a certification)</dt>
          <dd *ngIf="algorithm.nistQuantumSecurityLevel === 0">Source reports no quantum security category (0)</dd>
          <dd *ngIf="algorithm.nistQuantumSecurityLevel !== null && algorithm.nistQuantumSecurityLevel !== undefined && algorithm.nistQuantumSecurityLevel !== 0">Category {{ algorithm.nistQuantumSecurityLevel }}</dd>
          <dt *ngIf="algorithm.mode">Mode</dt><dd *ngIf="algorithm.mode">{{ algorithm.mode }}</dd>
          <dt *ngIf="algorithm.padding">Padding</dt><dd *ngIf="algorithm.padding">{{ algorithm.padding }}</dd>
        </dl>
        <section *ngIf="asset.properties.algorithmProperties?.cryptoFunctions?.length" aria-label="Source-declared cryptographic functions">
          <h4>Source-declared functions</h4>
          <ul class="asset-functions"><li *ngFor="let fn of asset.properties.algorithmProperties!.cryptoFunctions">{{ fn }}</li></ul>
        </section>
        <section *ngIf="asset.properties.certificateProperties as certificate" class="asset-properties" aria-label="Certificate properties">
          <h4>Certificate properties</h4>
          <dl>
            <dt *ngIf="certificate.subjectName">Subject</dt><dd *ngIf="certificate.subjectName">{{ certificate.subjectName }}</dd>
            <dt *ngIf="certificate.issuerName">Issuer</dt><dd *ngIf="certificate.issuerName">{{ certificate.issuerName }}</dd>
            <dt *ngIf="certificate.notValidBefore">Valid from</dt><dd *ngIf="certificate.notValidBefore"><time [attr.datetime]="certificate.notValidBefore">{{ certificate.notValidBefore }}</time></dd>
            <dt *ngIf="certificate.notValidAfter">Valid until</dt><dd *ngIf="certificate.notValidAfter"><time [attr.datetime]="certificate.notValidAfter">{{ certificate.notValidAfter }}</time></dd>
            <ng-container *ngIf="certificate.signatureAlgorithmRef as ref">
              <dt>Signature algorithm</dt><dd>{{ asset.signature_algorithm || 'Declared reference' }}
                <button *ngIf="findSignatureAsset(asset) as linked" type="button" (click)="selected = linked">View {{ linked.name }}</button>
                <code *ngIf="!findSignatureAsset(asset)">({{ ref }})</code>
              </dd>
            </ng-container>
            <ng-container *ngIf="certificate.subjectPublicKeyRef as ref">
              <dt>Subject public key</dt><dd>Declared reference <code>({{ ref }})</code></dd>
            </ng-container>
            <dt *ngIf="certificate.certificateFormat">Format</dt><dd *ngIf="certificate.certificateFormat">{{ certificate.certificateFormat }}</dd>
          </dl>
        </section>
        <section *ngIf="asset.certificate_evidence as evidence" class="asset-properties" aria-label="Source-reported certificate evidence">
          <ng-container *ngIf="evidence.serial_number || evidence.sha256_fingerprint || evidence.schema_serial_number || evidence.schema_fingerprint">
            <h4>Source-reported certificate evidence (not verified)</h4>
            <dl>
              <dt *ngIf="evidence.schema_serial_number">Serial number (CycloneDX certificateProperties)</dt><dd *ngIf="evidence.schema_serial_number"><code>{{ evidence.schema_serial_number }}</code></dd>
              <dt *ngIf="evidence.serial_number">X.509 serial number (component property)</dt><dd *ngIf="evidence.serial_number"><code>{{ evidence.serial_number }}</code></dd>
              <dt *ngIf="evidence.schema_fingerprint">Certificate fingerprint excluding signature (CycloneDX certificateProperties)</dt><dd *ngIf="evidence.schema_fingerprint"><code>{{ evidence.schema_fingerprint.alg }}: {{ evidence.schema_fingerprint.content }}</code></dd>
              <dt *ngIf="evidence.sha256_fingerprint">SHA-256 fingerprint (component property; scope unspecified)</dt><dd *ngIf="evidence.sha256_fingerprint"><code>{{ evidence.sha256_fingerprint }}</code></dd>
            </dl>
            <p *ngIf="serialsConflict(evidence.schema_serial_number, evidence.serial_number)">The reported serial numbers conflict; neither is selected as authoritative.</p>
          </ng-container>
        </section>
        <details><summary>Raw asset JSON</summary><pre tabindex="0">{{ asset | json }}</pre></details>
      </section>
      <cdk-virtual-scroll-viewport itemSize="128" class="assets"
        [style.height.px]="(document.data.length > 4 ? 4 : document.data.length) * 128"
        aria-label="Declared cryptographic assets">
        <article *cdkVirtualFor="let asset of document.data" class="asset" tabindex="0" [attr.aria-label]="'Cryptographic asset ' + asset.name">
          <div class="asset-heading">
            <strong>{{ asset.name }}</strong>
            <span class="badge" [attr.data-class]="asset.quantum_class">{{ asset.quantum_class | cryptoLabel }}</span>
            <button type="button" [attr.aria-label]="'View metadata for ' + asset.name" (click)="selected = asset">Asset details</button>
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
          <div *ngIf="asset.used_by_truncated" role="status">Reference list truncated at the safety limit.</div>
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
    .source, .endpoints { margin: 16px 0; padding: 12px; background: var(--surface-alt); border: 1px solid var(--border); border-radius: var(--radius); }
    .endpoints-list { border: 1px solid var(--border); border-radius: var(--radius); }
    .endpoint { height: 320px; box-sizing: border-box; overflow: auto; padding: 12px; border-bottom: 1px solid var(--border); overflow-wrap: anywhere; }
    .endpoint h4, .endpoint h5 { margin: 4px 0 8px; }
    .endpoint-ref { color: var(--text-secondary); }
    .probe-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 220px), 1fr)); gap: 10px; margin: 8px 0; }
    .probe-grid section { min-width: 0; padding: 10px; background: var(--surface); border-radius: var(--radius); }
    dl { display: grid; grid-template-columns: minmax(100px, max-content) minmax(0, 1fr); gap: 4px 10px; overflow-wrap: anywhere; }
    dd { margin: 0; }
    .asset-properties { margin: 12px 0; }
    .asset-functions { padding-inline-start: 1.5rem; }
    .ambiguity { color: var(--status-warning); }
    details { margin-top: 12px; }
    pre { max-height: 360px; overflow: auto; white-space: pre-wrap; overflow-wrap: anywhere; padding: 12px; background: var(--surface-alt); }
    @media (max-width: 600px) {
      :host { padding: 10px; }
      .probe-grid { grid-template-columns: 1fr; }
      dl { grid-template-columns: 1fr; }
      dd { margin-bottom: 6px; }
    }
  `],
})
export class DocumentCryptoComponent implements OnChanges {
  @Input({ required: true }) document!: CryptoDocument;
  selected: CryptoAsset | null = null;

  serialsConflict(schema?: string, extension?: string): boolean {
    const normalize = (serial: string) => serial.toLowerCase().replace(/^0+/, '') || '0';
    return !!schema && !!extension && normalize(schema) !== normalize(extension);
  }

  ngOnChanges(): void {
    this.selected = null;
  }

  findSignatureAsset(certificate: CryptoAsset): CryptoAsset | undefined {
    const ref = certificate.properties.certificateProperties?.signatureAlgorithmRef;
    // The backend only sets this name after resolving the ref across all components.
    if (!ref || !certificate.signature_algorithm) return undefined;
    const matches = this.document.data.filter(asset => asset.ref === ref);
    if (matches[0]?.name !== certificate.signature_algorithm || matches[0]?.properties.assetType !== 'algorithm') return undefined;
    return matches.length === 1 ? matches[0] : undefined;
  }
}
