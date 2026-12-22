import { ChangeDetectionStrategy, ChangeDetectorRef, Component, Input, OnChanges, OnDestroy, OnInit } from '@angular/core';
import { CommonModule } from '@angular/common';
import { RouterLink } from '@angular/router';
import { ScrollingModule } from '@angular/cdk/scrolling';
import { Subject, of } from 'rxjs';
import { catchError, switchMap, takeUntil } from 'rxjs/operators';
import { ApiService } from '../../core/api.service';
import { PaginatedResponse } from '../../core/api.models';
import { OwnerFilter } from '../../core/api.models';
import { CryptoInventoryItem } from '../../core/crypto.models';

@Component({
  selector: 'app-crypto-certificates',
  standalone: true,
  imports: [CommonModule, RouterLink, ScrollingModule],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <h3>Certificate expiry · next 90 days</h3>
    <p>Includes expired certificates. Missing or invalid expiry dates and uninspected documents are not counted;
      the list does not establish certificate coverage or runtime use.</p>
    <p *ngIf="error" role="alert">Could not load certificate expiries.</p>
    <p *ngIf="!result && !error" role="status">Loading certificate expiries…</p>
    <p *ngIf="result">{{ result.total }} declarations in the selected documents.</p>
    <p class="empty" *ngIf="result && !result.total">No declared certificates with a known expiry in this window.</p>
    <cdk-virtual-scroll-viewport *ngIf="result?.data?.length" itemSize="112" class="certificates" [style.height.px]="(result!.data.length > 3 ? 3 : result!.data.length) * 112" aria-label="Expiring declared certificates">
      <article *cdkVirtualFor="let item of result!.data" class="certificate" tabindex="0">
        <div class="row-heading"><strong>{{ item.name }}</strong> <span class="badge">Expiry: {{ item.properties.certificateProperties?.notValidAfter | date:'mediumDate' }}</span></div>
        <div>{{ item.project }} · {{ item.version || 'unknown version' }} · {{ item.cluster || 'no cluster' }} / {{ item.namespace || 'no namespace' }}</div>
        <div>Issuer: {{ item.properties.certificateProperties?.issuerName || 'unknown' }}</div>
        <a [routerLink]="['/sboms', item.sbom_id]">Document {{ item.sbom_id }}</a>
      </article>
    </cdk-virtual-scroll-viewport>
    <div class="pagination" *ngIf="result && result.total > result.page_size">
      <button type="button" (click)="load(result.page - 1)" [disabled]="result.page <= 1">Previous certificates</button>
      <span>Page {{ result.page }}</span>
      <button type="button" (click)="load(result.page + 1)" [disabled]="result.page * result.page_size >= result.total">Next certificates</button>
    </div>
  `,
  styleUrls: ['./crypto.css'],
  styles: [`:host { padding: 16px; background: var(--surface); border: 1px solid var(--border); border-radius: var(--radius); }
    .certificate { height: 112px; }
    @media (max-width: 640px) { :host { padding: 12px; } }`],
})
export class CryptoCertificatesComponent implements OnInit, OnChanges, OnDestroy {
  @Input() project = '';
  @Input() historical = false;
  @Input() scope: Pick<OwnerFilter, 'cluster' | 'namespace' | 'tag'> = {};
  result: PaginatedResponse<CryptoInventoryItem> | null = null;
  error = false;
  private initialized = false;
  private readonly requests$ = new Subject<{ project: string; historical: boolean; page: number; scope: Pick<OwnerFilter, 'cluster' | 'namespace' | 'tag'> }>();
  private readonly destroy$ = new Subject<void>();

  constructor(private readonly api: ApiService, private readonly cdr: ChangeDetectorRef) {}

  ngOnInit(): void {
    this.requests$.pipe(
      switchMap(({ project, historical, page, scope }) => this.api.getCryptoCertificates(project, historical, 90, page, scope).pipe(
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
    this.result = null;
    this.error = false;
    this.requests$.next({ project: this.project, historical: this.historical, page, scope: this.scope });
  }

  ngOnDestroy(): void {
    this.destroy$.next();
    this.destroy$.complete();
  }
}
