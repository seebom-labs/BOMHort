import { TestBed } from '@angular/core/testing';
import { describe, it, expect } from 'vitest';
import { LineChartComponent, LineSeries, niceScale, xLabelIndexes } from './line-chart.component';

function render(labels: string[], series: LineSeries[], caption = 'Open findings') {
  const fixture = TestBed.createComponent(LineChartComponent);
  fixture.componentRef.setInput('labels', labels);
  fixture.componentRef.setInput('series', series);
  fixture.componentRef.setInput('caption', caption);
  fixture.componentRef.setInput('xTitle', 'Day');
  fixture.detectChanges();
  return { fixture, el: fixture.nativeElement as HTMLElement, c: fixture.componentInstance };
}

describe('niceScale', () => {
  it('rounds the top up to a 1, 2 or 5 step', () => {
    expect(niceScale(0)).toEqual({ top: 1, step: 1 });
    expect(niceScale(3)).toEqual({ top: 3, step: 1 });
    expect(niceScale(7)).toEqual({ top: 8, step: 2 });
    expect(niceScale(18)).toEqual({ top: 20, step: 5 });
    expect(niceScale(130)).toEqual({ top: 150, step: 50 });
    expect(niceScale(4100)).toEqual({ top: 6000, step: 2000 });
  });
});

describe('xLabelIndexes', () => {
  it('labels every point when there are few', () => {
    expect(xLabelIndexes(0)).toEqual([]);
    expect(xLabelIndexes(3)).toEqual([0, 1, 2]);
  });

  it('labels six evenly spaced points, first and last included', () => {
    expect(xLabelIndexes(90)).toEqual([0, 18, 36, 53, 71, 89]);
  });
});

describe('LineChartComponent', () => {
  it('draws only colored series and scales them to the axis top', () => {
    const { el, c } = render(['d1', 'd2', 'd3'], [
      { label: 'Critical', color: 'red', values: [0, 4, 8] },
      { label: 'High', color: 'orange', dash: '6 3', values: [2, 2, 2] },
      { label: 'Total', values: [2, 6, 10] },
    ]);
    const lines = el.querySelectorAll('path.line');
    expect(lines.length).toBe(2);
    // top is 8: 0 at the bottom, 8 at the top, x spread over the width.
    expect(lines[0].getAttribute('d')).toBe('M0 100 L50 50 L100 0');
    expect(lines[1].getAttribute('stroke-dasharray')).toBe('6 3');
    expect(lines[0].getAttribute('stroke-dasharray')).toBeNull();
    expect(c.yLabels.map((t) => t.text)).toEqual(['0', '2', '4', '6', '8']);
  });

  it('puts every series, drawn or not, in the data table', () => {
    const { el } = render(['1.0.0', '1.1.0'], [
      { label: 'Critical', color: 'red', values: [1, 0] },
      { label: 'New', values: [0, 3] },
    ]);
    const head = [...el.querySelectorAll('thead th')].map((th) => th.textContent?.trim());
    expect(head).toEqual(['Day', 'Critical', 'New']);
    const rows = [...el.querySelectorAll('tbody tr')].map((tr) => [...tr.children].map((td) => td.textContent?.trim()));
    expect(rows).toEqual([['1.0.0', '1', '0'], ['1.1.0', '0', '3']]);
    expect(el.querySelector('caption')?.textContent).toBe('Open findings');
  });

  it('names the plot with a summary of the latest values', () => {
    const { el } = render(['2026-03-01', '2026-03-02'], [{ label: 'Critical', color: 'red', values: [5, 3] }]);
    const plot = el.querySelector('[role="img"]')!;
    expect(plot.getAttribute('aria-label')).toBe(
      'Open findings: 2 points from 2026-03-01 to 2026-03-02. Latest: Critical 3. Values are in the data table.');
    expect(el.querySelector('svg')?.getAttribute('aria-hidden')).toBe('true');
    expect(el.querySelector('.legend')?.textContent).toContain('Critical 3');
  });

  it('centers a single point and still draws it as a dot', () => {
    const { el } = render(['1.0.0'], [{ label: 'Critical', color: 'red', values: [2] }]);
    expect(el.querySelector('path.line')?.getAttribute('d')).toBe('M50 0');
    expect(el.querySelector('path.dots')?.getAttribute('d')).toBe('M50 0 h0');
    expect(el.querySelector('[role="img"]')?.getAttribute('aria-label')).toContain('1 point from 1.0.0 to 1.0.0');
  });

  it('drops the dots on a long series', () => {
    const labels = Array.from({ length: 61 }, (_, i) => `d${i}`);
    const { el } = render(labels, [{ label: 'Low', color: 'grey', values: labels.map(() => 1) }]);
    expect(el.querySelector('path.dots')).toBeNull();
    expect(el.querySelectorAll('.x-labels span').length).toBe(6);
  });

  it('says so when there is no data', () => {
    const { el } = render([], [{ label: 'Critical', color: 'red', values: [] }]);
    expect(el.querySelector('[role="img"]')?.getAttribute('aria-label')).toBe('Open findings: no data');
    expect(el.querySelector('path.line')?.getAttribute('d')).toBe('');
  });
});
