import { ChangeDetectionStrategy, ChangeDetectorRef, Component, OnDestroy, OnInit } from '@angular/core';
import { CommonModule } from '@angular/common';
import { FormsModule } from '@angular/forms';
import { ScrollingModule } from '@angular/cdk/scrolling';
import { RouterLink } from '@angular/router';
import { Subject, forkJoin, of } from 'rxjs';
import { catchError, switchMap, takeUntil } from 'rxjs/operators';
import { ApiService } from '../../core/api.service';
import { OwnerFilter, PaginatedResponse } from '../../core/api.models';
import { CryptoCoverage, CryptoInventoryItem, CryptoPolicyItem, CryptoPolicyResponse } from '../../core/crypto.models';
import { CryptoLibrariesComponent } from './crypto-libraries.component';
import { CryptoCertificatesComponent } from './crypto-certificates.component';
import { CryptoLabelPipe } from './crypto-label.pipe';

@Component({
  selector: 'app-crypto-inventory',
  standalone: true,
  imports: [CommonModule, FormsModule, ScrollingModule, RouterLink, CryptoLibrariesComponent, CryptoCertificatesComponent, CryptoLabelPipe],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <h1>Cryptography inventory</h1>
    <p class="notice">These are assets declared in documents, not proof of runtime use, impact, or post-quantum readiness.
      An empty result does not mean a project has no cryptography; documents may be uninspected or incomplete.</p>
    <form (ngSubmit)="load(1)">
      <label for="crypto-project">Project (exact)
      <input id="crypto-project" name="project" [(ngModel)]="project" placeholder="All projects"></label>
      <label for="crypto-search">Asset name contains
      <input id="crypto-search" name="search" [(ngModel)]="search" maxlength="200" placeholder="e.g. RSA or ML-KEM"></label>
      <label for="crypto-cluster">Cluster (exact)
      <input id="crypto-cluster" name="cluster" [(ngModel)]="cluster" placeholder="All clusters"></label>
      <label for="crypto-namespace">Namespace (exact)
      <input id="crypto-namespace" name="namespace" [(ngModel)]="namespace" placeholder="All namespaces"></label>
      <label for="crypto-tag">Tag (exact)
      <input id="crypto-tag" name="tag" [(ngModel)]="tag" placeholder="All tags"></label>
      <label for="crypto-class">Classification
      <select id="crypto-class" name="class" [(ngModel)]="cryptoClass">
        <option value="">All declared assets</option>
        <option value="quantum_vulnerable">Quantum-vulnerable public-key algorithms</option>
        <option value="quantum_reduced">Symmetric/hash algorithms with reduced quantum margin</option>
        <option value="pqc">Post-quantum algorithms</option>
        <option value="hybrid">Hybrid algorithms</option>
        <option value="unknown">Unknown or other algorithms and assets</option>
      </select></label>
      <label class="checkbox"><input type="checkbox" name="historical" [(ngModel)]="historical"> Include historical versions</label>
      <label class="checkbox"><input type="checkbox" name="policy" [(ngModel)]="policyView"> Evaluate operator policy</label>
      <button type="submit">Apply filters</button>
    </form>
    <div class="exports" aria-label="Export applied filters">
      <a class="export-link" [href]="api.cryptoInventoryReportUrl(appliedClass, appliedHistorical, appliedProject, appliedAssetScope)" download>Inventory CSV</a>
      <a class="export-link" [href]="api.cryptoMigrationReportUrl(appliedClass, appliedHistorical, appliedProject, appliedAssetScope)" download>Migration review CSV</a>
      <a class="export-link" *ngIf="appliedPolicyView" [href]="api.cryptoPolicyReportUrl(appliedClass, appliedHistorical, appliedProject, appliedAssetScope)" download>Policy findings CSV</a>
    </div>
    <p *ngIf="error" role="alert">Could not load cryptography inventory.</p>
    <p *ngIf="!result && !error" role="status">Loading cryptography inventory…</p>
    <section *ngIf="coverage" aria-label="Document coverage">
      <h2>Document coverage</h2>
      <p>Selected project and ownership scope, regardless of classification or asset name. Inspection does not prove completeness.</p>
      <div class="metrics">
        <div class="metric"><strong>{{ coverage.documents }}</strong> documents</div>
        <div class="metric"><strong>{{ coverage.with_assets }}</strong> with declared crypto assets</div>
        <div class="metric"><strong>{{ coverage.without_assets }}</strong> inspected without declared assets</div>
        <div class="metric"><strong>{{ coverage.uninspected }}</strong> not inspected</div>
      </div>
    </section>
    <section aria-label="Asset inventory">
    <h2>Declared assets</h2>
    <p class="empty" *ngIf="result && !result.total">No declared assets found for this filter. Coverage is unknown.</p>
    <p *ngIf="policyPresent === false">No crypto policy is configured; assets without matching rules are unknown.</p>
    <p *ngIf="result && result.total">{{ result.total }} declared assets; documents are shown separately.</p>
    <cdk-virtual-scroll-viewport *ngIf="result?.data?.length" itemSize="160" class="asset-list" [style.height.px]="(result!.data.length > 3 ? 3 : result!.data.length) * 160" aria-label="Declared cryptographic assets">
      <article *cdkVirtualFor="let item of result!.data" class="asset" tabindex="0">
        <div class="row-heading"><strong>{{ item.name }}</strong> <span class="badge" [attr.data-class]="item.quantum_class">{{ item.quantum_class | cryptoLabel }}</span></div>
        <div><a [routerLink]="['/projects', item.project]">{{ item.project }}</a>
          · version {{ item.version || 'unknown' }} · {{ item.cluster || 'no cluster' }} / {{ item.namespace || 'no namespace' }}</div>
        <div class="source" [title]="item.source_file">Source: {{ item.source_file }}</div>
        <div><a [routerLink]="['/sboms', item.sbom_id]">Document {{ item.sbom_id }}</a>
          <span *ngIf="item.ref"> · reference: {{ item.ref }}</span></div>
        <div *ngFor="let finding of policyFindings(item)">
          Policy: <span class="badge">{{ finding.status | cryptoLabel }}</span> <span *ngIf="finding.rule_id">({{ finding.rule_id }})</span>
          <span *ngIf="finding.sunset"> · sunset: {{ finding.sunset }}</span>
          <span *ngIf="finding.reason"> — {{ finding.reason }}</span>
        </div>
      </article>
    </cdk-virtual-scroll-viewport>
    <div class="pagination" *ngIf="result && result.total > result.page_size">
      <button type="button" (click)="load(result.page - 1)" [disabled]="result.page <= 1">Previous</button>
      <span>Page {{ result.page }}</span>
      <button type="button" (click)="load(result.page + 1)" [disabled]="result.page * result.page_size >= result.total">Next</button>
    </div>
    </section>
    <app-crypto-certificates [project]="appliedProject" [historical]="appliedHistorical" [scope]="appliedScope"></app-crypto-certificates>
    <app-crypto-libraries [project]="appliedProject" [historical]="appliedHistorical" [cluster]="appliedScope.cluster || ''" [namespace]="appliedScope.namespace || ''" [tag]="appliedScope.tag || ''"></app-crypto-libraries>
  `,
  styleUrls: ['./crypto.css'],
  styles: [`
    :host { padding: 24px; }
    .notice { padding: 12px 16px; background: var(--status-info-bg); border-left: 3px solid var(--accent); border-radius: var(--radius); }
    .exports { margin: 0 0 16px; }
    .source { overflow: hidden; white-space: nowrap; text-overflow: ellipsis; }
    form > label { flex: 1 1 160px; }
    form > label:has(select) { flex-basis: 300px; }
    .asset { height: 160px; }
    app-crypto-certificates, app-crypto-libraries { margin-top: 20px; }
    @media (max-width: 640px) { :host { padding: 12px; } }
  `],
})
export class CryptoInventoryComponent implements OnInit, OnDestroy {
  cryptoClass = '';
  project = '';
  search = '';
  cluster = '';
  namespace = '';
  tag = '';
  appliedScope: Pick<OwnerFilter, 'cluster' | 'namespace' | 'tag'> = {};
  appliedAssetScope: Pick<OwnerFilter, 'cluster' | 'namespace' | 'tag'> & { q?: string } = {};
  appliedProject = '';
  appliedClass = '';
  historical = false;
  appliedHistorical = false;
  policyView = false;
  appliedPolicyView = false;
  policyPresent: boolean | null = null;
  result: PaginatedResponse<CryptoInventoryItem> | null = null;
  coverage: CryptoCoverage | null = null;
  error = false;
  private readonly requests$ = new Subject<{ cryptoClass: string; historical: boolean; policyView: boolean; page: number; project: string; scope: Pick<OwnerFilter, 'cluster' | 'namespace' | 'tag'>; assetScope: Pick<OwnerFilter, 'cluster' | 'namespace' | 'tag'> & { q?: string } }>();
  private readonly destroy$ = new Subject<void>();

  constructor(readonly api: ApiService, private readonly cdr: ChangeDetectorRef) {}

  ngOnInit(): void {
    this.requests$.pipe(
      switchMap(({ cryptoClass, historical, policyView, page, project, scope, assetScope }) =>
        forkJoin({
          result: policyView ? this.api.getCryptoPolicy(cryptoClass, historical, page, project, assetScope) : this.api.getCryptoInventory(cryptoClass, historical, page, project, assetScope),
          coverage: this.api.getCryptoCoverage(historical, { ...scope, project }),
        }).pipe(
          catchError(() => { this.error = true; return of(null); }),
        )),
      takeUntil(this.destroy$),
    ).subscribe(response => {
      this.result = response?.result ?? null;
      this.policyPresent = response && 'policy_present' in response.result ? (response.result as CryptoPolicyResponse).policy_present : null;
      this.coverage = response?.coverage ?? null;
      this.cdr.markForCheck();
    });
    this.load(1);
  }

  load(page: number): void {
    this.appliedHistorical = this.historical;
    this.appliedProject = this.project.trim();
    const cluster = this.cluster.trim(), namespace = this.namespace.trim(), tag = this.tag.trim();
    if ((this.appliedScope.cluster || '') !== cluster || (this.appliedScope.namespace || '') !== namespace || (this.appliedScope.tag || '') !== tag) {
      this.appliedScope = { cluster, namespace, tag };
    }
    this.appliedClass = this.cryptoClass;
    this.appliedAssetScope = { ...this.appliedScope, q: this.search.trim() };
    this.appliedPolicyView = this.policyView;
    this.error = false;
    this.result = null;
    this.coverage = null;
    this.policyPresent = null;
    this.requests$.next({ cryptoClass: this.appliedClass, historical: this.appliedHistorical, policyView: this.appliedPolicyView, page, project: this.appliedProject, scope: this.appliedScope, assetScope: this.appliedAssetScope });
    this.cdr.markForCheck();
  }

  policyFindings(item: CryptoInventoryItem): CryptoPolicyItem['findings'] {
    return 'findings' in item ? (item as CryptoPolicyItem).findings : [];
  }

  ngOnDestroy(): void {
    this.destroy$.next();
    this.destroy$.complete();
  }
}
