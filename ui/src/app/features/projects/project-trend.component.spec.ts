import { TestBed } from '@angular/core/testing';
import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { ProjectTrend } from '../../core/api.models';
import { ProjectTrendComponent } from './project-trend.component';

const sev = (critical: number, high: number, medium: number, low: number) =>
  ({ total: critical + high + medium + low, critical, high, medium, low });

const TREND: ProjectTrend = {
  project: 'acme/api',
  points: [
    { sbom_id: 'aaaaaaaa-1111', version: '1.0.0', ingested_at: '2026-03-01T10:00:00Z', packages: 40,
      findings: sev(0, 1, 1, 1), suppressed_by_vex: 0, new: 0, fixed: 0, license_violations: 2 },
    { sbom_id: 'bbbbbbbb-2222', version: '', ingested_at: '2026-03-05T10:00:00Z', packages: 42,
      findings: sev(1, 1, 0, 1), suppressed_by_vex: 1, new: 1, fixed: 1, license_violations: 1 },
  ],
};

describe('ProjectTrendComponent', () => {
  let http: HttpTestingController;

  beforeEach(() => {
    TestBed.configureTestingModule({
      imports: [ProjectTrendComponent],
      providers: [provideHttpClient(), provideHttpClientTesting()],
    });
    http = TestBed.inject(HttpTestingController);
  });

  afterEach(() => http.verify());

  function create(name = 'acme/api') {
    const fixture = TestBed.createComponent(ProjectTrendComponent);
    fixture.componentRef.setInput('name', name);
    fixture.detectChanges();
    return fixture;
  }

  it('charts each version and tables new and fixed', () => {
    const fixture = create();
    http.expectOne('/api/v1/projects/acme%2Fapi/trend').flush(TREND);
    fixture.detectChanges();

    const c = fixture.componentInstance;
    // A version without a version string falls back to its SBOM id.
    expect(c.labels).toEqual(['1.0.0', 'bbbbbbbb']);
    const el = fixture.nativeElement as HTMLElement;
    const head = [...el.querySelectorAll('thead th')].map((th) => th.textContent?.trim());
    expect(head).toEqual(['Version', 'Critical', 'High', 'Medium', 'Low', 'Total', 'New', 'Fixed',
      'Suppressed by VEX', 'License violations', 'Packages']);
    const second = [...el.querySelectorAll('tbody tr')][1];
    expect([...second.children].map((td) => td.textContent?.trim()))
      .toEqual(['bbbbbbbb', '1', '1', '0', '1', '3', '1', '1', '1', '1', '42']);
    expect(el.querySelector('caption')?.textContent).toBe('Open findings per version of acme/api');
  });

  it('links the CSV of the project, name encoded', () => {
    const fixture = create();
    http.expectOne('/api/v1/projects/acme%2Fapi/trend').flush(TREND);
    fixture.detectChanges();
    expect((fixture.nativeElement as HTMLElement).querySelector('a.csv')?.getAttribute('href'))
      .toBe('/api/v1/projects/acme%2Fapi/trend?format=csv');
  });

  it('drops the answer for the previous project', () => {
    const fixture = create('old');
    const first = http.expectOne('/api/v1/projects/old/trend');
    fixture.componentRef.setInput('name', 'acme/api');
    fixture.detectChanges();
    expect(first.cancelled).toBe(true);
    http.expectOne('/api/v1/projects/acme%2Fapi/trend').flush(TREND);
    expect(fixture.componentInstance.trend?.project).toBe('acme/api');
  });

  it('shows an error state when the request fails', () => {
    const fixture = create();
    http.expectOne('/api/v1/projects/acme%2Fapi/trend').flush('nope', { status: 404, statusText: 'Not Found' });
    fixture.detectChanges();
    expect((fixture.nativeElement as HTMLElement).querySelector('.state')?.textContent).toContain('Trend unavailable');
  });
});
