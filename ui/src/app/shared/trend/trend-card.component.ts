import { Component, Input, OnChanges, OnDestroy, ChangeDetectionStrategy, ChangeDetectorRef } from '@angular/core';
import { Subscription } from 'rxjs';
import { ApiService } from '../../core/api.service';
import { OwnerFilter, SeverityCounts, TrendGranularity, TrendQuery, TrendSeries } from '../../core/api.models';
import { LineChartComponent, LineSeries } from '../charts/line-chart.component';

export interface TrendRange { days: number; granularity: TrendGranularity }

/** The picker. A year in days would be 365 points; weeks read better. */
export const TREND_RANGES: TrendRange[] = [
  { days: 30, granularity: 'day' },
  { days: 90, granularity: 'day' },
  { days: 365, granularity: 'week' },
];

const DAY_MS = 24 * 60 * 60 * 1000;

/** The four severity lines, styled like the severity badges, with a dash each so color is not the only cue. */
export function severitySeries(findings: SeverityCounts[]): LineSeries[] {
  return [
    { label: 'Critical', color: 'var(--severity-critical)', values: findings.map((f) => f.critical) },
    { label: 'High', color: 'var(--severity-high)', dash: '6 3', values: findings.map((f) => f.high) },
    { label: 'Medium', color: 'var(--severity-medium)', dash: '2 3', values: findings.map((f) => f.medium) },
    { label: 'Low', color: 'var(--severity-low)', dash: '8 3 2 3', values: findings.map((f) => f.low) },
  ];
}

/** The range of the last `days` days up to today, in UTC like the API. */
export function trendQuery(range: TrendRange, now = new Date()): TrendQuery {
  const from = new Date(now.getTime() - (range.days - 1) * DAY_MS);
  return { granularity: range.granularity, from: from.toISOString().slice(0, 10) };
}

/**
 * Open findings over time for one ownership scope (#518): the dashboard
 * passes the selected cluster, the fleet view a cluster or a namespace in
 * a cluster. Each point is the state at the end of its bucket.
 */
@Component({
  selector: 'app-trend-card',
  standalone: true,
  imports: [LineChartComponent],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <div class="trend-card">
      <div class="toolbar">
        <div class="ranges" role="group" aria-label="Trend range">
          @for (r of ranges; track r.days) {
            <button type="button" [attr.aria-pressed]="r === range" (click)="setRange(r)">{{ r.days }} days</button>
          }
        </div>
        <a class="csv" [href]="csvUrl" download>CSV</a>
      </div>

      @if (error) {
        <p class="state" role="status">Trend unavailable.</p>
      } @else if (!series) {
        <p class="state" role="status">Loading trend…</p>
      } @else {
        <app-line-chart [labels]="labels" [series]="chartSeries" xTitle="Period start" [caption]="caption" />
      }
    </div>
  `,
  styles: [`
    .trend-card { display: flex; flex-direction: column; gap: 12px; min-width: 0; }
    .toolbar { display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap; }
    .ranges { display: inline-flex; border: 1px solid var(--border); border-radius: 4px; overflow: hidden; }
    .ranges button {
      font: inherit; font-size: 0.72rem; padding: 4px 10px; border: none; background: var(--surface);
      color: var(--text-secondary); cursor: pointer;
    }
    .ranges button + button { border-left: 1px solid var(--border); }
    /* Text on --accent, and --accent as text, are under 4.5:1; the pressed state is marked by weight and an accent bar. */
    .ranges button[aria-pressed="true"] { background: var(--bg); color: var(--text); font-weight: 600; box-shadow: inset 0 -2px 0 var(--accent); }
    .ranges button:focus-visible, .csv:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }
    .csv { font-size: 0.72rem; color: var(--text-secondary); text-decoration: underline; }
    .state { margin: 0; padding: 24px 0; text-align: center; font-size: 0.8rem; color: var(--text-secondary); }
  `],
})
export class TrendCardComponent implements OnChanges, OnDestroy {
  /** Ownership scope; empty values mean every SBOM. Pass a stable object: each new one reloads. */
  @Input() owner: OwnerFilter = {};
  /** Names the scope in the table caption, e.g. "cluster prod-eu". */
  @Input() scopeLabel = 'all SBOMs';

  readonly ranges = TREND_RANGES;
  range: TrendRange = TREND_RANGES[1];
  series: TrendSeries | null = null;
  error = false;
  labels: string[] = [];
  chartSeries: LineSeries[] = [];
  csvUrl = '';

  private request: Subscription | null = null;

  constructor(
    private readonly api: ApiService,
    private readonly cdr: ChangeDetectorRef,
  ) {}

  get caption(): string {
    return `Open findings per ${this.range.granularity} over the last ${this.range.days} days, ${this.scopeLabel}`;
  }

  ngOnChanges(): void {
    this.load();
  }

  ngOnDestroy(): void {
    this.request?.unsubscribe();
  }

  setRange(range: TrendRange): void {
    if (range === this.range) return;
    this.range = range;
    this.load();
  }

  private load(): void {
    const q = trendQuery(this.range);
    this.csvUrl = this.api.trendReportUrl(q, this.owner);
    this.series = null;
    this.error = false;
    // A slow answer for the previous range or scope must not replace this one.
    this.request?.unsubscribe();
    this.request = this.api.getTrend(q, this.owner).subscribe({
      next: (s) => {
        this.series = s;
        this.labels = s.points.map((p) => p.start.slice(0, 10));
        const findings = s.points.map((p) => p.findings);
        this.chartSeries = [
          ...severitySeries(findings),
          { label: 'Total', values: findings.map((f) => f.total) },
          { label: 'Suppressed by VEX', values: s.points.map((p) => p.suppressed_by_vex) },
          { label: 'License violations', values: s.points.map((p) => p.license_violations) },
          { label: 'SBOMs ingested', values: s.points.map((p) => p.sboms_ingested) },
        ];
        this.cdr.markForCheck();
      },
      error: () => {
        this.error = true;
        this.cdr.markForCheck();
      },
    });
  }
}
