import { ChangeDetectionStrategy, ChangeDetectorRef, Component, Input, OnDestroy, OnInit } from '@angular/core';
import { CommonModule } from '@angular/common';
import { FormsModule } from '@angular/forms';
import { ScrollingModule } from '@angular/cdk/scrolling';
import { Subject, Subscription, of } from 'rxjs';
import { catchError, switchMap, takeUntil } from 'rxjs/operators';
import { ApiService } from '../../core/api.service';
import { CryptoAsset, CryptoDocument, CryptoHistoryRow, CryptoPolicyResponse, CryptoProject, CryptoProjectDocument, CryptoSummary } from '../../core/crypto.models';
import { PaginatedResponse } from '../../core/api.models';
import { CryptoLibrariesComponent } from '../crypto/crypto-libraries.component';
import { CryptoLabelPipe } from '../crypto/crypto-label.pipe';
import { CryptoAgilityComponent } from '../crypto/crypto-agility.component';

@Component({
  selector: 'app-crypto-panel',
  standalone: true,
  imports: [CommonModule, FormsModule, ScrollingModule, CryptoLibrariesComponent, CryptoLabelPipe, CryptoAgilityComponent],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <h2>Cryptography</h2>
    <p class="notice">Declared assets only; an empty or incomplete CBOM does not prove a project is safe or uses no cryptography.
      PQC capability and runtime use are not established by this view.</p>
    <form (ngSubmit)="loadVersion()">
      <label for="crypto-version">Product version
        <input id="crypto-version" name="version" [(ngModel)]="version" placeholder="Latest version" aria-describedby="crypto-version-hint">
      </label>
      <button type="submit">Show version</button>
      <span id="crypto-version-hint" class="meta">Leave empty to show the latest version.</span>
    </form>
    <p *ngIf="project">Showing version: {{ project.version || 'unknown' }}</p>
    <div *ngIf="summary" class="metrics" aria-label="Declared assets in this version">
      <div class="metric"><strong>{{ summary.quantum_vulnerable }}</strong> quantum-vulnerable public-key</div>
      <div class="metric"><strong>{{ summary.quantum_reduced }}</strong> reduced quantum margin</div>
      <div class="metric"><strong>{{ summary.pqc }}</strong> PQC</div>
      <div class="metric"><strong>{{ summary.hybrid }}</strong> hybrid</div>
      <div class="metric"><strong>{{ summary.unknown }}</strong> unknown or other</div>
    </div>
    <p *ngIf="summaryError" role="alert">Could not load cryptography indicators.</p>
    <app-crypto-agility *ngIf="project?.version" [project]="name" [version]="project!.version"></app-crypto-agility>
    <section aria-label="Cryptography version history">
      <h3>Version history</h3>
      <p>Ordered by latest document ingestion, not release date. Each row keeps its cluster and namespace;
        documents with matching versions may describe different artifacts. Counts are declarations, not deployments.</p>
      <button *ngIf="!history && !historyLoading" type="button" (click)="loadHistory(1)">Load version history</button>
      <p *ngIf="historyLoading" role="status">Loading version history…</p>
      <p *ngIf="historyError" role="alert">Could not load version history.</p>
      <p *ngIf="history && !history.total">No documents found.</p>
      <ul class="document-list" *ngIf="history">
        <li *ngFor="let row of history.data">
          <strong>{{ row.version || 'Unknown version' }}</strong> · {{ row.cluster || 'no cluster' }} / {{ row.namespace || 'no namespace' }}:
          {{ row.inspected }} of {{ row.documents }} documents inspected; {{ row.with_assets }} with declared crypto.
          <span *ngIf="row.inspected">{{ row.assets }} declared assets: {{ row.quantum_vulnerable }} quantum-vulnerable,
            {{ row.quantum_reduced }} reduced margin, {{ row.pqc }} PQC, {{ row.hybrid }} hybrid,
            {{ row.unknown }} unknown or other.</span>
          <span *ngIf="row.inspected < row.documents">Remaining documents have unknown coverage.</span>
        </li>
      </ul>
      <div class="pagination" *ngIf="history && history.total > history.page_size">
        <button type="button" (click)="loadHistory(history.page - 1)" [disabled]="history.page <= 1">Previous versions</button>
        <span>Page {{ history.page }}</span>
        <button type="button" (click)="loadHistory(history.page + 1)" [disabled]="history.page * history.page_size >= history.total">Next versions</button>
      </div>
    </section>
    <section *ngIf="project?.version">
      <h3>Policy for declared assets in this version</h3>
      <p>Declarations are evaluated separately; a matching project and version do not prove the same deployment.</p>
      <p *ngIf="policyError" role="alert">Could not load cryptography policy findings.</p>
      <p *ngIf="policy && !policy.policy_present">No crypto policy is configured; assets without matching rules are unknown.</p>
      <p *ngIf="policy && !policy.total">No declared assets to evaluate.</p>
      <cdk-virtual-scroll-viewport *ngIf="policy?.data?.length" itemSize="112" class="asset-list" [style.height.px]="(policy!.data.length > 3 ? 3 : policy!.data.length) * 112" aria-label="Cryptography policy findings">
        <div *cdkVirtualFor="let item of policy!.data" class="asset policy-row" tabindex="0">
          <strong>{{ item.name }}</strong> · {{ item.cluster || 'no cluster' }} / {{ item.namespace || 'no namespace' }}
          <div>{{ item.source_file }}</div>
          <div *ngFor="let finding of item.findings">
            <span class="badge">{{ finding.status | cryptoLabel }}</span> <span *ngIf="finding.rule_id">({{ finding.rule_id }})</span>
            <span *ngIf="finding.sunset"> · sunset: {{ finding.sunset }}</span>
            <span *ngIf="finding.reason"> — {{ finding.reason }}</span>
          </div>
        </div>
      </cdk-virtual-scroll-viewport>
      <div class="pagination" *ngIf="policy && policy.total > policy.page_size">
        <button type="button" (click)="loadPolicy(policy.page - 1)" [disabled]="policy.page <= 1">Previous policy findings</button>
        <span>Page {{ policy.page }}</span>
        <button type="button" (click)="loadPolicy(policy.page + 1)" [disabled]="policy.page * policy.page_size >= policy.total">Next policy findings</button>
      </div>
    </section>
    <p *ngIf="project && !project.version">Policy and library views by version are unavailable when the product version is unknown.</p>
    <p *ngIf="projectError" role="alert">Could not load cryptography documents.</p>
    <p *ngIf="!project && !projectError" role="status">Loading cryptography documents…</p>
    <p class="empty" *ngIf="project && !project.total">No documents for this version.</p>
    <section *ngIf="project?.total" aria-label="Cryptography documents">
    <h3>Source documents</h3>
    <p *ngIf="project && project.total">Documents remain separate: matching versions do not prove the same artifact.</p>
    <ul class="document-list" *ngIf="project">
      <li *ngFor="let doc of project.data">
        <button class="document-button" type="button" (click)="selectDocument(doc)" [attr.aria-pressed]="selected?.sbom_id === doc.sbom_id">
          <strong>{{ doc.source_file }}</strong>
          <span class="meta">{{ doc.cluster || 'no cluster' }} / {{ doc.namespace || 'no namespace' }}</span>
          <span class="badge">{{ doc.inspected ? doc.asset_count + ' declared assets' : 'not inspected' }}</span>
        </button>
      </li>
    </ul>
    <div class="pagination" *ngIf="project && project.total > project.page_size">
      <button type="button" (click)="loadProject(project.page - 1)" [disabled]="project.page <= 1">Previous documents</button>
      <span>Page {{ project.page }}</span>
      <button type="button" (click)="loadProject(project.page + 1)" [disabled]="project.page * project.page_size >= project.total">Next documents</button>
    </div>
    <p class="meta" *ngIf="!selected">Select a document to explore its declared assets.</p>
    </section>
    <p *ngIf="assetError" role="alert">Could not load cryptography assets.</p>
    <p *ngIf="selected && !document && !assetError" role="status">Loading declared assets…</p>
    <section *ngIf="selected && document">
      <h3>{{ selected.source_file }}</h3>
      <p *ngIf="!document.inspected">This document has not been inspected for crypto assets.</p>
      <p *ngIf="document.inspected && !document.total">This document declares no crypto assets; coverage is unknown.</p>
      <p *ngIf="document.total">Asset sections show this page only; references are declarations, not proof of runtime use.</p>
      <section *ngIf="document.source as source" class="evidence-source" aria-label="Cryptography inspection source">
        <h4>Source-reported metadata</h4>
        <p *ngIf="source.timestamp">Recorded <time [attr.datetime]="source.timestamp">{{ source.timestamp }}</time></p>
        <p *ngIf="source.tools.length">Tools: {{ source.tools.join(', ') }}</p>
        <p *ngIf="source.description">{{ source.description }}</p>
      </section>
      <section *ngIf="document.inspected" class="endpoint-evidence" aria-label="TLS endpoint probe evidence">
        <h4>TLS endpoint probe evidence</h4>
        <p class="meta">Only explicit tls:* properties are probe-reported evidence. Dependency links are declarations, not observed runtime use or proof of deployment. Class labels apply separately to a key-exchange group or authentication signature; they are not an overall readiness assessment.</p>
        <p *ngIf="!document.endpoints || (!document.endpoints.length && !document.source)">Endpoint evidence is unavailable in this stored snapshot; older snapshots may not preserve it. This is not evidence that no endpoints exist.</p>
        <p *ngIf="document.endpoints?.length === 0 && document.source">No supported TLS endpoint probe properties were found. Other properties may exist.</p>
        <p *ngIf="document.endpoints_truncated" class="ambiguity" role="note">Endpoint evidence is truncated at BOMHort's extraction limit; some records are omitted.</p>
        <p *ngIf="document.endpoints?.length">{{ document.endpoints!.length }} endpoint records from source properties.</p>
        <cdk-virtual-scroll-viewport *ngIf="document.endpoints?.length" itemSize="280" class="endpoint-list"
          [style.height.px]="(document.endpoints!.length > 3 ? 3 : document.endpoints!.length) * 280"
          aria-label="TLS endpoint records">
        <article class="endpoint" *cdkVirtualFor="let endpoint of document.endpoints" tabindex="0"
          [attr.aria-label]="'TLS endpoint evidence for ' + (endpoint.name || 'unnamed endpoint')">
          <h5>{{ endpoint.name || 'Unnamed endpoint' }}</h5>
          <p class="meta" *ngIf="endpoint.ref">Reference: {{ endpoint.ref }}</p>
          <p *ngIf="endpoint.ambiguous_ref" class="ambiguity" role="note">Reference is missing, duplicated, or invalid. The displayed endpoint name is source-reported and is not linked or approved.</p>
          <div class="probe-grid">
            <section aria-label="Default TLS probe properties">
              <strong>Default probe properties</strong>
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
              <strong>TLS 1.2 probe properties</strong>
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
          <p *ngIf="endpoint.ambiguous_properties.length" class="ambiguity"><strong>Ambiguous properties:</strong> {{ endpoint.ambiguous_properties.join(', ') }}. These values were not selected as evidence.</p>
          <p *ngIf="endpoint.dependency_refs.length"><strong>Declared dependency references:</strong> {{ endpoint.dependency_refs.join(', ') }}<span *ngIf="endpoint.dependency_refs_truncated"> (list truncated)</span></p>
          <p *ngIf="!endpoint.dependency_refs.length">No resolvable dependency references available.</p>
          <p [ngSwitch]="endpoint.dependency_refs_status" role="note">
            <span *ngSwitchCase="'complete'">Dependency reference resolution: complete for the reported list.</span>
            <span *ngSwitchCase="'unreported'">Dependency references were not reported.</span>
            <span *ngSwitchCase="'incomplete'">Dependency reference resolution is incomplete; some references may be missing.</span>
            <span *ngSwitchDefault>Dependency reference resolution status is unknown.</span>
          </p>
        </article>
        </cdk-virtual-scroll-viewport>
      </section>
      <section class="asset-group" *ngFor="let group of groups" [attr.aria-label]="group.label">
        <h4>{{ group.label }} ({{ group.assets.length }} on this page)</h4>
        <cdk-virtual-scroll-viewport *ngIf="group.assets.length" itemSize="128" class="asset-list" [style.height.px]="(group.assets.length > 3 ? 3 : group.assets.length) * 128" [attr.aria-label]="group.label">
          <div *cdkVirtualFor="let asset of group.assets" class="asset" tabindex="0">
            <div class="row-heading"><strong>{{ asset.name }}</strong>
            <span class="badge" [attr.data-class]="asset.quantum_class">{{ asset.quantum_class | cryptoLabel }}</span>
            <button type="button" (click)="selectedAsset = asset">Asset details</button>
            </div>
            <div>{{ asset.properties.assetType || 'unknown type' }}
              <span *ngIf="asset.properties.algorithmProperties as algorithm">
                {{ algorithm.primitive }} {{ algorithm.parameterSetIdentifier }} {{ algorithm.curve }}
              </span>
            </div>
            <div *ngIf="asset.used_by_components?.length">Named references:
              <span *ngFor="let component of asset.used_by_components">{{ component.name }} ({{ component.ref }}) </span>
            </div>
            <div *ngIf="asset.used_by_refs?.length">Referenced by: {{ asset.used_by_refs.join(', ') }}</div>
            <div *ngIf="asset.used_by_truncated" role="status">Reference list truncated at the safety limit.</div>
            <div *ngFor="let suite of asset.suite_indicators">
              Suite {{ suite.name || '(unnamed)' }}:
              <span *ngFor="let class of suite.classes" class="badge" [attr.data-class]="class">{{ class | cryptoLabel }}</span>
              <span *ngIf="!suite.classes.length">no recognized algorithm references</span>
              <span *ngIf="suite.unresolved_refs"> · {{ suite.unresolved_refs }} unknown or ambiguous references</span>
            </div>
          </div>
        </cdk-virtual-scroll-viewport>
        <p class="meta" *ngIf="!group.assets.length">None declared on this page.</p>
      </section>
      <section *ngIf="selectedAsset as asset" aria-label="Cryptographic asset details">
        <h4>Declared metadata: {{ asset.name }}</h4>
        <button type="button" (click)="selectedAsset = null">Close details</button>
        <p *ngIf="asset.certificate_evidence">Certificate evidence is source-reported, not verified:
          schema fields come from CycloneDX certificate properties; the other fields come from X.509 component properties.
          Serial numbers may conflict. The schema fingerprint excludes the signature; the extension fingerprint's scope is unspecified.</p>
        <pre tabindex="0">{{ asset | json }}</pre>
      </section>
      <div class="pagination" *ngIf="document.total > document.page_size">
        <button type="button" (click)="loadAssets(document.page - 1)" [disabled]="document.page <= 1">Previous assets</button>
        <span>Page {{ document.page }}</span>
        <button type="button" (click)="loadAssets(document.page + 1)" [disabled]="document.page * document.page_size >= document.total">Next assets</button>
      </div>
    </section>
    <app-crypto-libraries *ngIf="project?.version" [project]="name" [version]="project!.version"></app-crypto-libraries>
  `,
  styleUrls: ['../crypto/crypto.css'],
  styles: [`
    .notice { padding: 12px 16px; background: var(--status-info-bg); border-left: 3px solid var(--accent); border-radius: var(--radius); }
    .asset { height: 128px; } .policy-row { height: 112px; }
    .asset-group { margin: 16px 0; }
    .endpoint-evidence, .evidence-source { margin: 16px 0; padding: 14px; background: var(--surface-alt); border: 1px solid var(--border); border-radius: var(--radius); }
    .endpoint-list { border: 1px solid var(--border); border-radius: var(--radius); }
    .endpoint { height: 280px; box-sizing: border-box; padding: 12px; background: var(--surface); border: 1px solid var(--border); border-radius: var(--radius); overflow: auto; overflow-wrap: anywhere; }
    .endpoint h5 { margin-bottom: 6px; font-size: .82rem; }
    .endpoint p { margin: 6px 0; }
    .probe-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr)); gap: 10px; margin: 10px 0; }
    .probe-grid section { padding: 10px; background: var(--surface-alt); border-radius: var(--radius); }
    dl { display: grid; grid-template-columns: auto 1fr; gap: 2px 8px; margin-top: 4px; font-size: .75rem; }
    dt { color: var(--text-secondary); } dd { margin: 0; overflow-wrap: anywhere; }
    .ambiguity { color: var(--status-warning); }
    @media (max-width: 600px) { .probe-grid { grid-template-columns: 1fr; } }
    app-crypto-libraries { margin-top: 20px; }
    .document-list { list-style: none; display: grid; gap: 8px; margin: 12px 0; padding: 0; }
    .document-button { width: 100%; justify-content: space-between; text-align: left; flex-wrap: wrap; overflow-wrap: anywhere; }
    .document-button[aria-pressed=true] { border-color: var(--accent); background: var(--status-info-bg); }
    pre { max-height: 360px; overflow: auto; white-space: pre-wrap; overflow-wrap: anywhere; padding: 12px;
      background: var(--surface-alt); border: 1px solid var(--border); border-radius: var(--radius); font-size: .75rem; }
  `],
})
export class CryptoPanelComponent implements OnInit, OnDestroy {
  @Input({ required: true }) name = '';
  version = '';
  project: CryptoProject | null = null;
  document: CryptoDocument | null = null;
  selected: CryptoProjectDocument | null = null;
  selectedAsset: CryptoAsset | null = null;
  groups: { label: string; assets: CryptoAsset[] }[] = [];
  summary: CryptoSummary | null = null;
  summaryError = false;
  private summaryRequest: Subscription | null = null;
  history: PaginatedResponse<CryptoHistoryRow> | null = null;
  historyError = false;
  historyLoading = false;
  private historyRequest: Subscription | null = null;
  policy: CryptoPolicyResponse | null = null;
  policyError = false;
  private policyRequest: Subscription | null = null;
  projectError = false;
  assetError = false;
  private readonly projects$ = new Subject<{ version: string; page: number }>();
  private readonly assets$ = new Subject<{ id: string; page: number }>();
  private readonly cancelAssets$ = new Subject<void>();
  private readonly destroy$ = new Subject<void>();

  constructor(private readonly api: ApiService, private readonly cdr: ChangeDetectorRef) {}

  ngOnInit(): void {
    this.projects$.pipe(
      switchMap(({ version, page }) => this.api.getProjectCrypto(this.name, version, page).pipe(
        catchError(() => { this.projectError = true; return of(null); }),
      )), takeUntil(this.destroy$),
    ).subscribe(project => {
      this.project = project;
      if (project?.version) {
        this.summaryRequest = this.api.getCryptoSummary({ project: this.name, version: project.version }).subscribe({
          next: summary => { this.summary = summary; this.cdr.markForCheck(); },
          error: () => { this.summaryError = true; this.cdr.markForCheck(); },
        });
        this.loadPolicy(1);
      }
      this.cdr.markForCheck();
    });
    this.assets$.pipe(
      switchMap(({ id, page }) => this.api.getDocumentCrypto(id, page).pipe(
        catchError(() => { this.assetError = true; return of(null); }),
        takeUntil(this.cancelAssets$),
      )), takeUntil(this.destroy$),
    ).subscribe(document => {
      this.document = document;
      this.groups = document ? this.groupAssets(document.data) : [];
      this.cdr.markForCheck();
    });
    this.loadProject(1);
  }

  loadVersion(): void {
    this.loadProject(1);
  }

  loadHistory(page: number): void {
    this.historyRequest?.unsubscribe();
    this.historyLoading = true;
    this.historyError = false;
    this.historyRequest = this.api.getProjectCryptoHistory(this.name, page).subscribe({
      next: history => { this.history = history; this.historyLoading = false; this.cdr.markForCheck(); },
      error: () => { this.historyError = true; this.historyLoading = false; this.cdr.markForCheck(); },
    });
  }

  loadProject(page: number): void {
    this.projectError = false;
    this.assetError = false;
    this.project = null;
    this.summaryRequest?.unsubscribe();
    this.policyRequest?.unsubscribe();
    this.summary = null;
    this.summaryError = false;
    this.policy = null;
    this.policyError = false;
    this.cancelAssets$.next();
    this.selected = null;
    this.selectedAsset = null;
    this.document = null;
    this.groups = [];
    this.projects$.next({ version: this.version.trim(), page });
  }

  selectDocument(doc: CryptoProjectDocument): void {
    this.selected = doc;
    this.loadAssets(1);
  }

  loadPolicy(page: number): void {
    if (!this.project?.version) return;
    this.policyRequest?.unsubscribe();
    this.policy = null;
    this.policyError = false;
    this.policyRequest = this.api.getCryptoPolicy('', false, page, this.name, { version: this.project.version }).subscribe({
      next: policy => { this.policy = policy; this.cdr.markForCheck(); },
      error: () => { this.policyError = true; this.cdr.markForCheck(); },
    });
  }

  loadAssets(page: number): void {
    if (!this.selected) return;
    this.assetError = false;
    this.selectedAsset = null;
    this.document = null;
    this.groups = [];
    this.assets$.next({ id: this.selected.sbom_id, page });
  }

  private groupAssets(assets: CryptoAsset[]): { label: string; assets: CryptoAsset[] }[] {
    const groups = [
      { type: 'algorithm', label: 'Algorithms', assets: [] as CryptoAsset[] },
      { type: 'protocol', label: 'Protocols', assets: [] as CryptoAsset[] },
      { type: 'certificate', label: 'Certificates', assets: [] as CryptoAsset[] },
      { type: 'related-crypto-material', label: 'Key material', assets: [] as CryptoAsset[] },
      { type: '', label: 'Unknown or other assets', assets: [] as CryptoAsset[] },
    ];
    for (const asset of assets) {
      (groups.find(group => group.type === asset.properties.assetType) ?? groups[4]).assets.push(asset);
    }
    return groups;
  }

  ngOnDestroy(): void {
    this.summaryRequest?.unsubscribe();
    this.historyRequest?.unsubscribe();
    this.policyRequest?.unsubscribe();
    this.destroy$.next();
    this.destroy$.complete();
  }
}
