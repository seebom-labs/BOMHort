import { ChangeDetectionStrategy, ChangeDetectorRef, Component, Input, OnDestroy, OnInit } from '@angular/core';
import { CommonModule } from '@angular/common';
import { FormsModule } from '@angular/forms';
import { ScrollingModule } from '@angular/cdk/scrolling';
import { Subject, Subscription, of } from 'rxjs';
import { catchError, switchMap, takeUntil } from 'rxjs/operators';
import { ApiService } from '../../core/api.service';
import { CryptoAsset, CryptoDocument, CryptoPolicyResponse, CryptoProject, CryptoProjectDocument, CryptoSummary } from '../../core/crypto.models';
import { CryptoLibrariesComponent } from '../crypto/crypto-libraries.component';

@Component({
  selector: 'app-crypto-panel',
  standalone: true,
  imports: [CommonModule, FormsModule, ScrollingModule, CryptoLibrariesComponent],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <h2>Cryptography</h2>
    <p>Declared assets only; an empty or incomplete CBOM does not prove a project is safe or uses no cryptography.
      PQC capability and runtime use are not established by this view.</p>
    <form (ngSubmit)="loadVersion()">
      <label for="crypto-version">Product version (leave empty for latest)</label>
      <input id="crypto-version" name="version" [(ngModel)]="version">
      <button type="submit">Show version</button>
    </form>
    <p *ngIf="project">Showing version: {{ project.version || 'unknown' }}</p>
    <p *ngIf="summary">
      Declared assets in this version: {{ summary.quantum_vulnerable }} quantum-vulnerable public-key,
      {{ summary.quantum_reduced }} reduced quantum margin, {{ summary.pqc }} PQC,
      {{ summary.hybrid }} hybrid, {{ summary.unknown }} unknown or other.
    </p>
    <p *ngIf="summaryError" role="alert">Could not load cryptography indicators.</p>
    <section *ngIf="project?.version">
      <h3>Policy for declared assets in this version</h3>
      <p>Declarations are evaluated separately; a matching project and version do not prove the same deployment.</p>
      <p *ngIf="policyError" role="alert">Could not load cryptography policy findings.</p>
      <p *ngIf="policy && !policy.policy_present">No crypto policy is configured; assets without matching rules are unknown.</p>
      <p *ngIf="policy && !policy.total">No declared assets to evaluate.</p>
      <cdk-virtual-scroll-viewport *ngIf="policy?.total" itemSize="112" class="asset-list" aria-label="Cryptography policy findings">
        <div *cdkVirtualFor="let item of policy!.data" class="asset">
          <strong>{{ item.name }}</strong> · {{ item.cluster || 'no cluster' }} / {{ item.namespace || 'no namespace' }}
          <div>{{ item.source_file }}</div>
          <div *ngFor="let finding of item.findings">
            {{ finding.status }} <span *ngIf="finding.rule_id">({{ finding.rule_id }})</span>
            <span *ngIf="finding.sunset"> · sunset: {{ finding.sunset }}</span>
            <span *ngIf="finding.reason"> — {{ finding.reason }}</span>
          </div>
        </div>
      </cdk-virtual-scroll-viewport>
      <div *ngIf="policy && policy.total > policy.page_size">
        <button type="button" (click)="loadPolicy(policy.page - 1)" [disabled]="policy.page <= 1">Previous policy findings</button>
        <span>Page {{ policy.page }}</span>
        <button type="button" (click)="loadPolicy(policy.page + 1)" [disabled]="policy.page * policy.page_size >= policy.total">Next policy findings</button>
      </div>
    </section>
    <p *ngIf="project && !project.version">Policy and library views by version are unavailable when the product version is unknown.</p>
    <p *ngIf="projectError" role="alert">Could not load cryptography documents.</p>
    <p *ngIf="project && !project.total">No documents for this version.</p>
    <p *ngIf="project && project.total">Documents remain separate: matching versions do not prove the same artifact.</p>
    <ul *ngIf="project">
      <li *ngFor="let doc of project.data">
        <button type="button" (click)="selectDocument(doc)">{{ doc.source_file }}</button>
        — {{ doc.cluster || 'no cluster' }} / {{ doc.namespace || 'no namespace' }}:
        {{ doc.inspected ? doc.asset_count + ' declared assets' : 'not inspected' }}
      </li>
    </ul>
    <div *ngIf="project && project.total > project.page_size">
      <button type="button" (click)="loadProject(project.page - 1)" [disabled]="project.page <= 1">Previous documents</button>
      <span>Page {{ project.page }}</span>
      <button type="button" (click)="loadProject(project.page + 1)" [disabled]="project.page * project.page_size >= project.total">Next documents</button>
    </div>
    <p *ngIf="assetError" role="alert">Could not load cryptography assets.</p>
    <app-crypto-libraries *ngIf="project?.version" [project]="name" [version]="project!.version"></app-crypto-libraries>
    <section *ngIf="selected && document">
      <h3>{{ selected.source_file }}</h3>
      <p *ngIf="!document.inspected">This document has not been inspected for crypto assets.</p>
      <p *ngIf="document.inspected && !document.total">This document declares no crypto assets; coverage is unknown.</p>
      <p *ngIf="document.total">Asset sections show this page only; references are declarations, not proof of runtime use.</p>
      <section *ngFor="let group of groups" [attr.aria-label]="group.label">
        <h4>{{ group.label }} ({{ group.assets.length }} on this page)</h4>
        <cdk-virtual-scroll-viewport *ngIf="group.assets.length" itemSize="112" class="asset-list" [attr.aria-label]="group.label">
          <div *cdkVirtualFor="let asset of group.assets" class="asset">
            <strong>{{ asset.name }}</strong> — {{ asset.quantum_class }}
            <button type="button" (click)="selectedAsset = asset">Asset details</button>
            <div>{{ asset.properties.assetType || 'unknown type' }}
              <span *ngIf="asset.properties.algorithmProperties as algorithm">
                {{ algorithm.primitive }} {{ algorithm.parameterSetIdentifier }} {{ algorithm.curve }}
              </span>
            </div>
            <div *ngIf="asset.used_by_components?.length">Named references:
              <span *ngFor="let component of asset.used_by_components">{{ component.name }} ({{ component.ref }}) </span>
            </div>
            <div *ngIf="asset.used_by_refs?.length">Referenced by: {{ asset.used_by_refs.join(', ') }}</div>
          </div>
        </cdk-virtual-scroll-viewport>
      </section>
      <section *ngIf="selectedAsset as asset" aria-label="Cryptographic asset details">
        <h4>Declared metadata: {{ asset.name }}</h4>
        <pre>{{ asset | json }}</pre>
      </section>
      <div *ngIf="document.total > document.page_size">
        <button type="button" (click)="loadAssets(document.page - 1)" [disabled]="document.page <= 1">Previous assets</button>
        <span>Page {{ document.page }}</span>
        <button type="button" (click)="loadAssets(document.page + 1)" [disabled]="document.page * document.page_size >= document.total">Next assets</button>
      </div>
    </section>
  `,
  styles: [`.asset-list { height: 336px; max-width: 100%; } .asset { height: 112px; overflow: auto; }
    pre { white-space: pre-wrap; overflow-wrap: anywhere; }`],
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
    this.policyRequest?.unsubscribe();
    this.destroy$.next();
    this.destroy$.complete();
  }
}
