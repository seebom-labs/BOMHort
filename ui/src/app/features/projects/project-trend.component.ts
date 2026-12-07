import { Component, Input, OnChanges, OnDestroy, ChangeDetectionStrategy, ChangeDetectorRef } from '@angular/core';
import { Subscription } from 'rxjs';
import { ApiService } from '../../core/api.service';
import { ProjectTrend } from '../../core/api.models';
import { LineChartComponent, LineSeries } from '../../shared/charts/line-chart.component';
import { severitySeries } from '../../shared/trend/trend-card.component';

/**
 * Open findings per version of one project, oldest version first (#518).
 * New and fixed compare each version with the one before it; they are in
 * the data table and the CSV.
 */
@Component({
  selector: 'app-project-trend',
  standalone: true,
  imports: [LineChartComponent],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <section class="project-trend" aria-labelledby="project-trend-title">
      <div class="toolbar">
        <h2 id="project-trend-title">Findings per version</h2>
        <a class="csv" [href]="csvUrl" download>CSV</a>
      </div>
      @if (error) {
        <p class="state" role="status">Trend unavailable.</p>
      } @else if (!trend) {
        <p class="state" role="status">Loading trend…</p>
      } @else {
        <app-line-chart [labels]="labels" [series]="chartSeries" xTitle="Version" [caption]="'Open findings per version of ' + name" />
      }
    </section>
  `,
  styles: [`
    .project-trend {
      display: flex; flex-direction: column; gap: 12px; margin-bottom: 16px; padding: 16px;
      background: var(--surface); border: 1px solid var(--border); border-radius: 4px;
    }
    .toolbar { display: flex; align-items: baseline; justify-content: space-between; gap: 8px; }
    h2 { margin: 0; font-size: 0.8rem; font-weight: 600; color: var(--dark); text-transform: uppercase; letter-spacing: 0.03em; }
    .csv { font-size: 0.72rem; color: var(--text-secondary); text-decoration: underline; }
    .csv:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }
    .state { margin: 0; padding: 24px 0; text-align: center; font-size: 0.8rem; color: var(--text-secondary); }
  `],
})
export class ProjectTrendComponent implements OnChanges, OnDestroy {
  @Input({ required: true }) name = '';

  trend: ProjectTrend | null = null;
  error = false;
  labels: string[] = [];
  chartSeries: LineSeries[] = [];
  csvUrl = '';

  private request: Subscription | null = null;

  constructor(
    private readonly api: ApiService,
    private readonly cdr: ChangeDetectorRef,
  ) {}

  ngOnChanges(): void {
    this.csvUrl = this.api.projectTrendReportUrl(this.name);
    this.trend = null;
    this.error = false;
    this.request?.unsubscribe();
    this.request = this.api.getProjectTrend(this.name).subscribe({
      next: (t) => {
        this.trend = t;
        // An SBOM without a version still needs a distinct label.
        this.labels = t.points.map((p) => p.version || p.sbom_id.slice(0, 8));
        const findings = t.points.map((p) => p.findings);
        this.chartSeries = [
          ...severitySeries(findings),
          { label: 'Total', values: findings.map((f) => f.total) },
          { label: 'New', values: t.points.map((p) => p.new) },
          { label: 'Fixed', values: t.points.map((p) => p.fixed) },
          { label: 'Suppressed by VEX', values: t.points.map((p) => p.suppressed_by_vex) },
          { label: 'License violations', values: t.points.map((p) => p.license_violations) },
          { label: 'Packages', values: t.points.map((p) => p.packages) },
        ];
        this.cdr.markForCheck();
      },
      error: () => {
        this.error = true;
        this.cdr.markForCheck();
      },
    });
  }

  ngOnDestroy(): void {
    this.request?.unsubscribe();
  }
}
