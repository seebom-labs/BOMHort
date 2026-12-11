import { Component, Input, OnChanges, ChangeDetectionStrategy } from '@angular/core';
import { DecimalPipe } from '@angular/common';

/**
 * One line, or one table column. A series without `color` is not drawn: it
 * is a column of the data table only.
 */
export interface LineSeries {
  label: string;
  values: number[];
  color?: string;
  /** stroke-dasharray, so lines differ by more than color. */
  dash?: string;
}

interface DrawnSeries { label: string; color: string; dash: string; path: string; dots: string; last: number }
interface AxisLabel { text: string; pos: number }

// Above this many points the dots would merge into the line.
const MAX_DOTS = 60;
// The x axis shows at most this many labels.
const MAX_X_LABELS = 6;

/**
 * Line chart for a few series over the same x positions (#518).
 *
 * The plot is an SVG with viewBox 0 0 100 100 stretched to the box, so lines
 * keep a constant width (non-scaling-stroke) and the axis labels are HTML
 * placed by percentage: they stay readable at any width. Dots are zero
 * length round capped segments, which stay round when the plot stretches.
 *
 * The SVG is hidden from assistive technology. Its accessible name is a
 * one-line summary, and every value is in the data table below it.
 */
@Component({
  selector: 'app-line-chart',
  standalone: true,
  imports: [DecimalPipe],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <figure class="line-chart">
      <div class="plot-area" role="img" [attr.aria-label]="summary">
        <div class="y-labels" aria-hidden="true">
          @for (t of yLabels; track t.pos) {
            <span [style.top.%]="t.pos">{{ t.text }}</span>
          }
        </div>
        <div class="plot">
          <svg viewBox="0 0 100 100" preserveAspectRatio="none" aria-hidden="true" focusable="false">
            @for (t of yLabels; track t.pos) {
              <line class="grid" x1="0" x2="100" [attr.y1]="t.pos" [attr.y2]="t.pos" vector-effect="non-scaling-stroke" />
            }
            @for (s of drawn; track s.label) {
              <path class="line" [attr.d]="s.path" [style.stroke]="s.color" [attr.stroke-dasharray]="s.dash || null"
                    vector-effect="non-scaling-stroke" />
              @if (s.dots) {
                <path class="dots" [attr.d]="s.dots" [style.stroke]="s.color" vector-effect="non-scaling-stroke" />
              }
            }
          </svg>
          <div class="x-labels" aria-hidden="true">
            @for (l of xAxis; track l.pos) {
              <span [style.left.%]="l.pos" [class.first]="l.pos === 0" [class.last]="l.pos === 100" [class.mid]="l.pos !== 0 && l.pos !== 100">{{ l.text }}</span>
            }
          </div>
        </div>
      </div>

      <figcaption class="legend">
        @for (s of drawn; track s.label) {
          <span class="legend-item">
            <svg class="swatch" viewBox="0 0 16 4" aria-hidden="true" focusable="false">
              <line x1="0" y1="2" x2="16" y2="2" [style.stroke]="s.color" [attr.stroke-dasharray]="s.dash || null" />
            </svg>
            {{ s.label }} <strong>{{ s.last | number }}</strong>
          </span>
        }
      </figcaption>

      <details class="data">
        <summary>Data table</summary>
        <div class="table-wrap" tabindex="0">
          <table>
            <caption>{{ caption }}</caption>
            <thead>
              <tr>
                <th scope="col">{{ xTitle }}</th>
                @for (s of series; track s.label) {
                  <th scope="col">{{ s.label }}</th>
                }
              </tr>
            </thead>
            <tbody>
              @for (x of labels; track $index; let i = $index) {
                <tr>
                  <th scope="row">{{ x }}</th>
                  @for (s of series; track s.label) {
                    <td>{{ s.values[i] | number }}</td>
                  }
                </tr>
              }
            </tbody>
          </table>
        </div>
      </details>
    </figure>
  `,
  styles: [`
    .line-chart { margin: 0; display: flex; flex-direction: column; gap: 10px; min-width: 0; container-type: inline-size; }
    .plot-area { display: flex; gap: 8px; height: var(--line-chart-height, 200px); }
    .y-labels { position: relative; width: 3.2em; flex-shrink: 0; margin-bottom: 20px; }
    .y-labels span {
      position: absolute; right: 0; transform: translateY(-50%);
      font-size: 0.7rem; color: var(--text-secondary); font-variant-numeric: tabular-nums;
    }
    .plot { position: relative; flex: 1; min-width: 0; display: flex; flex-direction: column; }
    .plot svg { flex: 1; width: 100%; min-height: 0; overflow: visible; }
    .grid { stroke: var(--border); stroke-width: 1; }
    .line { fill: none; stroke-width: 2; stroke-linejoin: round; stroke-linecap: round; }
    .dots { fill: none; stroke-width: 6; stroke-linecap: round; }
    .x-labels { position: relative; height: 20px; }
    .x-labels span {
      position: absolute; top: 4px; transform: translateX(-50%); white-space: nowrap;
      font-size: 0.7rem; color: var(--text-secondary);
    }
    .x-labels span.first { transform: none; }
    .x-labels span.last { transform: translateX(-100%); }
    /* Six dates do not fit a phone or the fleet panel: keep the first and the last. */
    @container (max-width: 520px) { .x-labels span.mid { display: none; } }
    .legend { display: flex; flex-wrap: wrap; gap: 6px 14px; font-size: 0.75rem; color: var(--text-secondary); }
    .legend-item { display: inline-flex; align-items: center; gap: 6px; }
    .legend-item strong { color: var(--text); font-variant-numeric: tabular-nums; }
    .swatch { width: 16px; height: 4px; overflow: visible; }
    .swatch line { stroke-width: 2.5; }
    .data summary { cursor: pointer; font-size: 0.75rem; color: var(--text-secondary); width: fit-content; }
    .data summary:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }
    /* --text-muted is under 4.5:1 on --surface in both themes; labels use --text-secondary. */
    .table-wrap { overflow-x: auto; max-height: 280px; overflow-y: auto; margin-top: 8px; }
    table { border-collapse: collapse; font-size: 0.75rem; width: 100%; }
    caption { text-align: left; font-size: 0.72rem; color: var(--text-secondary); padding-bottom: 4px; }
    th, td { padding: 3px 8px; border-bottom: 1px solid var(--border); text-align: right; white-space: nowrap; }
    th[scope="row"], thead th:first-child { text-align: left; font-weight: 500; }
    thead th { position: sticky; top: 0; background: var(--surface); font-weight: 600; color: var(--text-secondary); }
    td { font-variant-numeric: tabular-nums; }
  `],
})
export class LineChartComponent implements OnChanges {
  /** One label per x position, e.g. a date or a version. */
  @Input() labels: string[] = [];
  @Input() series: LineSeries[] = [];
  /** Header of the label column in the data table. */
  @Input() xTitle = '';
  /** Caption of the data table; also starts the accessible summary. */
  @Input() caption = '';

  drawn: DrawnSeries[] = [];
  yLabels: AxisLabel[] = [];
  xAxis: AxisLabel[] = [];
  summary = '';

  ngOnChanges(): void {
    const n = this.labels.length;
    const plotted = this.series.filter((s) => s.color);
    const max = Math.max(0, ...plotted.flatMap((s) => s.values.slice(0, n)));
    const { top, step } = niceScale(max);

    const x = (i: number) => (n === 1 ? 50 : (i / (n - 1)) * 100);
    const y = (v: number) => 100 - (v / top) * 100;
    this.drawn = plotted.map((s) => {
      const pts = s.values.slice(0, n).map((v, i) => `${round(x(i))} ${round(y(v))}`);
      return {
        label: s.label,
        color: s.color!,
        dash: s.dash ?? '',
        path: pts.length ? 'M' + pts.join(' L') : '',
        dots: pts.length <= MAX_DOTS ? pts.map((p) => `M${p} h0`).join(' ') : '',
        last: s.values[n - 1] ?? 0,
      };
    });

    this.yLabels = [];
    for (let v = 0; v <= top; v += step) {
      this.yLabels.push({ text: compact(v), pos: round(y(v)) });
    }
    this.xAxis = xLabelIndexes(n).map((i) => ({ text: this.labels[i], pos: round(x(i)) }));

    const latest = this.drawn.map((s) => `${s.label} ${s.last}`).join(', ');
    this.summary = n === 0
      ? `${this.caption}: no data`
      : `${this.caption}: ${n} ${n === 1 ? 'point' : 'points'} from ${this.labels[0]} to ${this.labels[n - 1]}. Latest: ${latest}. Values are in the data table.`;
  }
}

/** Top of the y axis and its tick step: 1, 2 or 5 times a power of ten, about 4 ticks. */
export function niceScale(max: number): { top: number; step: number } {
  if (max <= 0) return { top: 1, step: 1 };
  const raw = max / 4;
  const pow = Math.pow(10, Math.floor(Math.log10(raw)));
  const step = Math.max(1, [1, 2, 5, 10].map((m) => m * pow).find((s) => s >= raw)!);
  return { top: Math.ceil(max / step) * step, step };
}

/** Evenly spaced label indexes, always including the first and the last. */
export function xLabelIndexes(n: number): number[] {
  if (n <= MAX_X_LABELS) return Array.from({ length: n }, (_, i) => i);
  const out: number[] = [];
  for (let k = 0; k < MAX_X_LABELS; k++) {
    out.push(Math.round((k * (n - 1)) / (MAX_X_LABELS - 1)));
  }
  return out;
}

function round(v: number): number {
  return Math.round(v * 100) / 100;
}

function compact(v: number): string {
  return v >= 1000 ? `${round(v / 1000)}k` : String(v);
}
