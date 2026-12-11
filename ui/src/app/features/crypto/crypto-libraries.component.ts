import { ChangeDetectionStrategy, ChangeDetectorRef, Component, Input, OnChanges, OnDestroy, OnInit } from '@angular/core';
import { CommonModule } from '@angular/common';
import { FormsModule } from '@angular/forms';
import { ScrollingModule } from '@angular/cdk/scrolling';
import { Subject, Subscription, of } from 'rxjs';
import { catchError, switchMap, takeUntil } from 'rxjs/operators';
import { ApiService } from '../../core/api.service';
import { PaginatedResponse } from '../../core/api.models';
import { CryptoLibraryItem, CryptoLibrarySummaryItem } from '../../core/crypto.models';
import { CryptoLabelPipe } from './crypto-label.pipe';

@Component({
  selector: 'app-crypto-libraries',
  standalone: true,
  imports: [CommonModule, FormsModule, ScrollingModule, CryptoLabelPipe],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <h3>Cryptographic libraries</h3>
    <p>These packages are identified by an explicit catalogue. A shipped library or catalogued PQC
      capability does not prove build configuration, runtime use, or post-quantum readiness.
      An empty result does not prove that no cryptographic libraries are present.</p>
    <form (ngSubmit)="load(1)">
      <label>Cluster (exact)<input name="cluster" [(ngModel)]="cluster" placeholder="All clusters"></label>
      <label>Namespace (exact)<input name="namespace" [(ngModel)]="namespace" placeholder="All namespaces"></label>
      <label>Tag (exact)<input name="tag" [(ngModel)]="tag" placeholder="All tags"></label>
      <button type="submit">Filter libraries</button>
    </form>
    <button type="button" (click)="startSummary()">Show library/version summary</button>
    <p *ngIf="summaryError" role="alert">Could not load library summary.</p>
    <section *ngIf="summary" aria-label="Library version summary">
      <h4>Library versions</h4>
      <p>{{ summary.total }} library/version groups. Open findings count document-and-package associations,
        not unique vulnerabilities across the fleet. Mixed package URLs have unknown capability.</p>
      <p class="empty" *ngIf="!summary.total">No library versions found for this selection.</p>
      <cdk-virtual-scroll-viewport *ngIf="summary.data.length" itemSize="180" class="libraries" [style.height.px]="(summary.data.length > 3 ? 3 : summary.data.length) * 180" aria-label="Grouped cryptographic libraries">
        <article *cdkVirtualFor="let item of summary.data" class="library" tabindex="0">
          <div class="row-heading"><strong>{{ item.name }}</strong> <span class="badge">{{ item.package_version || 'Unknown version' }}</span> <span class="meta">{{ item.match | cryptoLabel }}</span></div>
          <div>{{ item.project_count }} projects · {{ item.document_count }} documents</div>
          <div>Open document/package findings: {{ item.open_vulnerabilities }} · PQC capability: {{ item.pqc_capability | cryptoLabel }}</div>
          <div *ngIf="item.reason">{{ item.reason }}</div>
          <div *ngIf="item.pqc_capability === 'catalogued_capability' && item.pqc_source">Upstream release evidence: {{ item.pqc_source }}</div>
        </article>
      </cdk-virtual-scroll-viewport>
      <div class="pagination" *ngIf="summary.total > summary.page_size">
        <button type="button" (click)="loadSummary(summary.page - 1)" [disabled]="summary.page <= 1">Previous library groups</button>
        <span>Page {{ summary.page }}</span>
        <button type="button" (click)="loadSummary(summary.page + 1)" [disabled]="summary.page * summary.page_size >= summary.total">Next library groups</button>
      </div>
    </section>
    <p *ngIf="error" role="alert">Could not load cryptographic libraries.</p>
    <p *ngIf="!result && !error" role="status">Loading cryptographic libraries…</p>
    <p class="empty" *ngIf="result && !result.total">No catalogued libraries found for this selection.</p>
    <p *ngIf="result?.total">{{ result!.total }} package declarations; documents and ownership scopes remain separate.</p>
    <cdk-virtual-scroll-viewport *ngIf="result?.data?.length" itemSize="180" class="libraries" [style.height.px]="(result!.data.length > 3 ? 3 : result!.data.length) * 180" aria-label="Cryptographic libraries">
      <article *cdkVirtualFor="let item of result!.data" class="library" tabindex="0">
        <div class="row-heading"><strong>{{ item.name }}</strong> <span>{{ item.package_name }}</span> <span class="badge">{{ item.package_version || 'Unknown version' }}</span>
        <span class="badge" *ngIf="item.deprecated">Deprecated in catalogue</span></div>
        <div>{{ item.project }} · product {{ item.version || 'unknown' }} · {{ item.cluster || 'no cluster' }} / {{ item.namespace || 'no namespace' }}</div>
        <div class="meta">{{ item.purl }}</div>
        <div>{{ item.project_count }} distinct projects declare this package identity and version in this selection.</div>
        <div>Open findings: {{ item.open_vulnerabilities }} · PQC capability: {{ item.pqc_capability | cryptoLabel }}
          <span *ngIf="item.reason"> — {{ item.reason }}</span></div>
        <div *ngIf="item.pqc_capability === 'catalogued_capability' && item.pqc_source">
          Upstream release evidence: {{ item.pqc_source }}
        </div>
        <div class="meta">Document: {{ item.sbom_id }}</div>
      </article>
    </cdk-virtual-scroll-viewport>
    <div class="pagination" *ngIf="result && result.total > result.page_size">
      <button type="button" (click)="load(result.page - 1)" [disabled]="result.page <= 1">Previous libraries</button>
      <span>Page {{ result.page }}</span>
      <button type="button" (click)="load(result.page + 1)" [disabled]="result.page * result.page_size >= result.total">Next libraries</button>
    </div>
  `,
  styleUrls: ['./crypto.css'],
  styles: [`:host { padding: 16px; background: var(--surface); border: 1px solid var(--border); border-radius: var(--radius); }
    .library { height: 180px; } form > label { flex: 1 1 140px; }
    :host > button { margin-bottom: 12px; }
    @media (max-width: 640px) { :host { padding: 12px; } }`],
})
export class CryptoLibrariesComponent implements OnInit, OnChanges, OnDestroy {
  @Input() project = '';
  @Input() version = '';
  @Input() historical = false;
  @Input() cluster = '';
  @Input() namespace = '';
  @Input() tag = '';
  result: PaginatedResponse<CryptoLibraryItem> | null = null;
  summary: PaginatedResponse<CryptoLibrarySummaryItem> | null = null;
  summaryError = false;
  private summaryRequest: Subscription | null = null;
  private summaryScope: { project: string; version: string; historical: boolean; cluster: string; namespace: string; tag: string } | null = null;
  error = false;
  private initialized = false;
  private readonly requests$ = new Subject<{ project: string; version: string; historical: boolean; page: number; cluster: string; namespace: string; tag: string }>();
  private readonly destroy$ = new Subject<void>();

  constructor(private readonly api: ApiService, private readonly cdr: ChangeDetectorRef) {}

  ngOnInit(): void {
    this.requests$.pipe(
      switchMap(({ project, version, historical, page, cluster, namespace, tag }) => this.api.getCryptoLibraries(project, version, historical, page, cluster, tag, namespace).pipe(
        catchError(() => { this.error = true; return of(null); }),
      )),
      takeUntil(this.destroy$),
    ).subscribe(result => { this.result = result; this.cdr.markForCheck(); });
    this.initialized = true;
    this.load(1);
  }

  ngOnChanges(): void {
    if (this.initialized) this.load(1);
  }

  load(page: number): void {
    this.summaryRequest?.unsubscribe();
    this.summary = null;
    this.summaryError = false;
    this.summaryScope = null;
    this.result = null;
    this.error = false;
    this.requests$.next({ project: this.project, version: this.version, historical: this.historical, page, cluster: this.cluster.trim(), namespace: this.namespace.trim(), tag: this.tag.trim() });
  }

  startSummary(): void {
    this.summaryScope = { project: this.project, version: this.version, historical: this.historical,
      cluster: this.cluster.trim(), tag: this.tag.trim(), namespace: this.namespace.trim() };
    this.loadSummary(1);
  }

  loadSummary(page: number): void {
    if (!this.summaryScope) return;
    const scope = this.summaryScope;
    this.summaryRequest?.unsubscribe();
    this.summary = null;
    this.summaryError = false;
    this.summaryRequest = this.api.getCryptoLibrarySummary(scope.project, scope.version, scope.historical, page, scope.cluster, scope.tag, scope.namespace).subscribe({
      next: summary => { this.summary = summary; this.cdr.markForCheck(); },
      error: () => { this.summaryError = true; this.cdr.markForCheck(); },
    });
  }

  ngOnDestroy(): void {
    this.summaryRequest?.unsubscribe();
    this.destroy$.next();
    this.destroy$.complete();
  }
}
