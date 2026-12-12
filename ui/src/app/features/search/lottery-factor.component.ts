import { Component, DestroyRef, OnInit, ChangeDetectionStrategy, ChangeDetectorRef } from '@angular/core';
import { CommonModule } from '@angular/common';
import { FormsModule } from '@angular/forms';
import { takeUntilDestroyed } from '@angular/core/rxjs-interop';
import { ApiService } from '../../core/api.service';
import { LotteryFactorItem, LotteryFactorResponse } from '../../core/api.models';

type SortField = 'lottery_factor' | 'used_by_projects' | 'last_commit';

@Component({
  selector: 'app-lottery-factor',
  standalone: true,
  imports: [CommonModule, FormsModule],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <div class="page">
      <h1>Lottery Factor</h1>
      <p class="subtitle">
        Dependencies whose upstream maintenance rests on very few active contributors.
        Factor 1 is a single active maintainer; factor 5 is a healthy team.
      </p>

      <div class="toolbar" *ngIf="data">
        <div class="summary-card">
          <span class="big-number">{{ data.summary.total_packages_analyzed | number }}</span>
          <span class="label">Analyzed</span>
        </div>
        <div class="summary-card">
          <span class="big-number">{{ data.summary.lottery_factor_1 | number }}</span>
          <span class="label">Factor 1</span>
        </div>
        <div class="summary-card">
          <span class="big-number">{{ data.summary.lottery_factor_2 | number }}</span>
          <span class="label">Factor 2</span>
        </div>
        <div class="summary-card">
          <span class="big-number">{{ data.summary.stale_dependencies | number }}</span>
          <span class="label">Stale</span>
        </div>
        <div class="summary-card">
          <span class="big-number">{{ data.summary.archived_dependencies | number }}</span>
          <span class="label">Archived</span>
        </div>
        <label class="threshold-label">
          Show factor at most
          <select [ngModel]="threshold" (ngModelChange)="onThresholdChange($event)">
            <option *ngFor="let t of thresholds" [ngValue]="t">{{ t }}</option>
          </select>
        </label>
      </div>

      <div *ngIf="loading" class="loading">Loading lottery factor data...</div>

      <div *ngIf="!loading && error" class="error-state">
        <p>Unable to load lottery factor data.</p>
        <button (click)="load()">Retry</button>
      </div>

      <div *ngIf="!loading && !error && data && data.at_risk_packages.length === 0" class="empty-state">
        No dependencies at or below the selected lottery factor threshold.
      </div>

      <div class="table-container" *ngIf="!loading && !error && data && data.at_risk_packages.length > 0">
        <table class="risk-table">
          <thead>
            <tr>
              <th class="sortable col-factor" (click)="toggleSort('lottery_factor')" [class.active]="sortBy === 'lottery_factor'">Factor</th>
              <th>Package</th>
              <th class="sortable col-num" (click)="toggleSort('used_by_projects')" [class.active]="sortBy === 'used_by_projects'">Used By</th>
              <th class="sortable col-num" (click)="toggleSort('last_commit')" [class.active]="sortBy === 'last_commit'">Last Commit</th>
              <th class="col-num">Active</th>
              <th class="col-num">Top Contrib</th>
              <th>Risk Flags</th>
            </tr>
          </thead>
          <tbody>
            <tr *ngFor="let item of data.at_risk_packages; trackBy: trackByItem" [ngClass]="'factor-row-' + item.lottery_factor">
              <td class="col-factor">
                <span class="factor-badge" [ngClass]="'factor-' + item.lottery_factor">{{ item.lottery_factor }}</span>
              </td>
              <td>
                <a class="pkg-name" [href]="item.repo_url" target="_blank" rel="noopener noreferrer">{{ item.package_name }}</a>
              </td>
              <td class="col-num">{{ item.used_by_projects | number }}</td>
              <td class="col-num">{{ item.last_commit }}</td>
              <td class="col-num">{{ item.active_maintainers | number }}</td>
              <td class="col-num">{{ item.top_contributor_pct | number: '1.1-1' }}%</td>
              <td>
                <span class="flag-chip" *ngFor="let flag of item.risk_flags">{{ flag }}</span>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
    </div>
  `,
  styles: [`
    .page { padding: 24px; height: 100%; display: flex; flex-direction: column; }
    h1 { margin: 0; font-size: 1.1rem; font-weight: 700; letter-spacing: -0.02em; }
    .subtitle { color: var(--text-secondary); margin: 4px 0 16px; font-size: 0.8rem; }
    .toolbar { display: flex; align-items: center; gap: 12px; margin-bottom: 16px; flex-wrap: wrap; }
    .summary-card { display: inline-flex; flex-direction: column; align-items: center; background: var(--surface-alt); padding: 10px 20px; border-radius: 4px; border: 1px solid var(--border); }
    .big-number { font-size: 1.3rem; font-weight: 700; color: var(--text); letter-spacing: -0.02em; }
    .label { font-size: 0.65rem; color: var(--text-secondary); text-transform: uppercase; letter-spacing: 0.04em; }
    .threshold-label { font-size: 0.8rem; color: var(--text-secondary); display: inline-flex; gap: 6px; align-items: center; }
    .threshold-label select { background: var(--bg); color: var(--text); border: 1px solid var(--border); border-radius: 4px; padding: 4px 6px; font-size: 0.85rem; }
    .table-container { flex: 1; overflow: auto; }
    .risk-table { width: 100%; border-collapse: collapse; font-size: 0.85rem; }
    .risk-table th { text-align: left; padding: 8px 12px; font-size: 0.7rem; font-weight: 600; color: var(--text-secondary); text-transform: uppercase; letter-spacing: 0.04em; border-bottom: 2px solid var(--border); background: var(--bg); position: sticky; top: 0; z-index: 1; }
    .risk-table td { padding: 10px 12px; border-bottom: 1px solid var(--border); vertical-align: middle; }
    .sortable { cursor: pointer; user-select: none; }
    .sortable:hover { color: var(--accent); }
    .sortable.active { color: var(--accent); }
    .col-factor { width: 70px; text-align: center; }
    .col-num { width: 110px; text-align: center; font-variant-numeric: tabular-nums; }
    .pkg-name { font-weight: 600; color: var(--accent); text-decoration: none; }
    .pkg-name:hover { text-decoration: underline; }
    .factor-badge { display: inline-block; min-width: 26px; padding: 2px 8px; border-radius: 10px; font-weight: 700; font-size: 0.8rem; }
    .factor-1 { background: var(--severity-critical-bg); color: var(--severity-critical); }
    .factor-2 { background: var(--severity-high-bg); color: var(--severity-high); }
    .factor-3 { background: var(--severity-medium-bg); color: var(--severity-medium); }
    .factor-4 { background: var(--severity-low-bg); color: var(--severity-low); }
    .factor-5 { background: var(--status-success-bg); color: var(--status-success); }
    .factor-row-1 td:first-child { box-shadow: inset 3px 0 0 var(--severity-critical); }
    .factor-row-2 td:first-child { box-shadow: inset 3px 0 0 var(--severity-high); }
    .flag-chip { display: inline-block; background: var(--surface-alt); color: var(--text-secondary); border: 1px solid var(--border); border-radius: 3px; padding: 1px 6px; margin-right: 4px; font-size: 0.72rem; font-family: monospace; }
    .loading, .empty-state, .error-state { color: var(--text-muted); padding: 24px 0; }
    .error-state button { background: var(--bg); color: var(--text); border: 1px solid var(--border); border-radius: 4px; padding: 6px 14px; cursor: pointer; }
  `],
})
export class LotteryFactorComponent implements OnInit {
  data: LotteryFactorResponse | null = null;
  loading = true;
  error = false;
  threshold = 2;
  sortBy: SortField = 'lottery_factor';
  readonly thresholds = [1, 2, 3, 4, 5];

  constructor(
    private readonly api: ApiService,
    private readonly cdr: ChangeDetectorRef,
    private readonly destroyRef: DestroyRef,
  ) {}

  ngOnInit(): void {
    this.load();
  }

  load(): void {
    this.loading = true;
    this.error = false;
    this.api
      .getLotteryFactor(this.threshold, this.sortBy)
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next: (data) => {
          this.data = data;
          this.loading = false;
          this.cdr.markForCheck();
        },
        error: () => {
          this.error = true;
          this.loading = false;
          this.cdr.markForCheck();
        },
      });
  }

  onThresholdChange(value: number): void {
    this.threshold = value;
    this.load();
  }

  toggleSort(field: SortField): void {
    this.sortBy = field;
    this.load();
  }

  trackByItem(_index: number, item: LotteryFactorItem): string {
    return item.repo_url;
  }
}
