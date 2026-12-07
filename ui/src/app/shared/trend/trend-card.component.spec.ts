import { TestBed } from '@angular/core/testing';
import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { TrendSeries } from '../../core/api.models';
import { TREND_RANGES, TrendCardComponent, trendQuery } from './trend-card.component';

const sev = (critical: number, high: number, medium: number, low: number) =>
  ({ total: critical + high + medium + low, critical, high, medium, low });

const SERIES: TrendSeries = {
  granularity: 'day', from: '2026-03-14', to: '2026-03-15',
  points: [
    { start: '2026-03-14T00:00:00Z', end: '2026-03-15T00:00:00Z', sboms_ingested: 2,
      findings: sev(1, 2, 0, 0), suppressed_by_vex: 0, license_violations: 4 },
    { start: '2026-03-15T00:00:00Z', end: '2026-03-16T00:00:00Z', sboms_ingested: 0,
      findings: sev(0, 2, 1, 0), suppressed_by_vex: 1, license_violations: 4 },
  ],
};

describe('trendQuery', () => {
  it('starts days - 1 days before today, in UTC', () => {
    // 00:30 in Berlin is still the 15th in UTC.
    const now = new Date('2026-03-16T00:30:00+01:00');
    expect(trendQuery(TREND_RANGES[0], now)).toEqual({ granularity: 'day', from: '2026-02-14' });
    expect(trendQuery(TREND_RANGES[1], now)).toEqual({ granularity: 'day', from: '2025-12-16' });
    expect(trendQuery(TREND_RANGES[2], now)).toEqual({ granularity: 'week', from: '2025-03-16' });
  });
});

describe('TrendCardComponent', () => {
  let http: HttpTestingController;

  beforeEach(() => {
    TestBed.configureTestingModule({
      imports: [TrendCardComponent],
      providers: [provideHttpClient(), provideHttpClientTesting()],
    });
    http = TestBed.inject(HttpTestingController);
  });

  afterEach(() => http.verify());

  function create(owner = {}) {
    const fixture = TestBed.createComponent(TrendCardComponent);
    fixture.componentRef.setInput('owner', owner);
    fixture.componentRef.setInput('scopeLabel', 'cluster prod-eu');
    fixture.detectChanges();
    return fixture;
  }

  const isTrend = (r: { url: string }) => r.url === '/api/v1/stats/trend';

  it('loads 90 days by day for the scope and charts the four severities', () => {
    const fixture = create({ cluster: 'prod-eu', namespace: '' });
    const req = http.expectOne(isTrend);
    expect(req.request.params.get('granularity')).toBe('day');
    expect(req.request.params.get('from')).toBe(trendQuery(TREND_RANGES[1]).from);
    expect(req.request.params.get('cluster')).toBe('prod-eu');
    expect(req.request.params.has('namespace')).toBe(false);
    req.flush(SERIES);
    fixture.detectChanges();

    const c = fixture.componentInstance;
    expect(c.labels).toEqual(['2026-03-14', '2026-03-15']);
    const byLabel = Object.fromEntries(c.chartSeries.map((s) => [s.label, s.values]));
    expect(byLabel['Critical']).toEqual([1, 0]);
    expect(byLabel['Medium']).toEqual([0, 1]);
    expect(byLabel['Total']).toEqual([3, 3]);
    expect(byLabel['Suppressed by VEX']).toEqual([0, 1]);
    expect(byLabel['License violations']).toEqual([4, 4]);
    expect(byLabel['SBOMs ingested']).toEqual([2, 0]);
    const el = fixture.nativeElement as HTMLElement;
    expect(el.querySelectorAll('path.line').length).toBe(4);
    expect(el.querySelector('caption')?.textContent).toBe('Open findings per day over the last 90 days, cluster prod-eu');
  });

  it('links the CSV of the same range and scope', () => {
    const fixture = create({ cluster: 'prod-eu' });
    http.expectOne(isTrend).flush(SERIES);
    fixture.detectChanges();
    const href = (fixture.nativeElement as HTMLElement).querySelector('a.csv')!.getAttribute('href')!;
    const url = new URL(href, 'http://h');
    expect(url.pathname).toBe('/api/v1/stats/trend');
    expect(url.searchParams.get('format')).toBe('csv');
    expect(url.searchParams.get('cluster')).toBe('prod-eu');
    expect(url.searchParams.get('granularity')).toBe('day');
  });

  it('switches to a year by week and marks the pressed range', () => {
    const fixture = create();
    http.expectOne(isTrend).flush(SERIES);
    fixture.detectChanges();
    const buttons = [...(fixture.nativeElement as HTMLElement).querySelectorAll('.ranges button')] as HTMLButtonElement[];
    expect(buttons.map((b) => b.getAttribute('aria-pressed'))).toEqual(['false', 'true', 'false']);

    buttons[2].click();
    fixture.detectChanges();
    const req = http.expectOne(isTrend);
    expect(req.request.params.get('granularity')).toBe('week');
    expect(req.request.params.get('from')).toBe(trendQuery(TREND_RANGES[2]).from);
    req.flush({ ...SERIES, granularity: 'week' });
    fixture.detectChanges();
    expect(buttons.map((b) => b.getAttribute('aria-pressed'))).toEqual(['false', 'false', 'true']);
  });

  it('does not refetch when the pressed range is clicked again', () => {
    const fixture = create();
    http.expectOne(isTrend).flush(SERIES);
    fixture.componentInstance.setRange(fixture.componentInstance.range);
    http.expectNone(isTrend);
  });

  it('drops the answer for a previous range', () => {
    const fixture = create();
    const first = http.expectOne(isTrend);
    fixture.componentInstance.setRange(TREND_RANGES[0]);
    expect(first.cancelled).toBe(true);
    http.expectOne(isTrend).flush(SERIES);
    expect(fixture.componentInstance.series).toBe(SERIES);
  });

  it('reloads when the scope changes', () => {
    const fixture = create({ cluster: 'prod-eu' });
    http.expectOne(isTrend).flush(SERIES);
    fixture.componentRef.setInput('owner', { cluster: 'prod-us', namespace: 'payments' });
    fixture.detectChanges();
    const req = http.expectOne(isTrend);
    expect(req.request.params.get('cluster')).toBe('prod-us');
    expect(req.request.params.get('namespace')).toBe('payments');
    req.flush(SERIES);
  });

  it('shows an error state instead of a chart when the request fails', () => {
    const fixture = create();
    http.expectOne(isTrend).flush('boom', { status: 500, statusText: 'Server Error' });
    fixture.detectChanges();
    const el = fixture.nativeElement as HTMLElement;
    expect(el.querySelector('.state')?.textContent).toContain('Trend unavailable');
    expect(el.querySelector('app-line-chart')).toBeNull();
  });
});
