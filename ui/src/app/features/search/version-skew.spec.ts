import { describe, it, expect } from 'vitest';
import { TestBed } from '@angular/core/testing';
import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { provideRouter } from '@angular/router';
import { VersionSkewItem, VersionSkewResponse, VersionSkewDetail } from '../../core/api.models';
import { VersionSkewComponent } from './version-skew.component';

describe('VersionSkew Models', () => {
  it('should parse a version skew response', () => {
    const response: VersionSkewResponse = {
      total_skewed_packages: 42,
      page: 1,
      page_size: 50,
      items: [
        {
          package_name: 'golang.org/x/net',
          purl: 'pkg:golang/golang.org/x/net@v0.17.0',
          version_count: 3,
          project_count: 5,
          is_direct_in_count: 2,
          versions: [
            { version: 'v0.17.0', project_count: 3, projects: ['etcd-io/raft', 'kubernetes/kubernetes'] },
            { version: 'v0.21.0', project_count: 2, projects: ['prometheus/prometheus'] },
          ],
        },
      ],
    };

    expect(response.total_skewed_packages).toBe(42);
    expect(response.items).toHaveLength(1);
    expect(response.items[0].package_name).toBe('golang.org/x/net');
    expect(response.items[0].versions[0].projects).toContain('etcd-io/raft');
  });

  it('should handle empty items array', () => {
    const response: VersionSkewResponse = {
      total_skewed_packages: 0,
      page: 1,
      page_size: 50,
      items: [],
    };

    expect(response.items).toHaveLength(0);
  });

  it('should support sorting by version_count', () => {
    const items: VersionSkewItem[] = [
      { package_name: 'a', purl: '', version_count: 2, project_count: 10, is_direct_in_count: 0, versions: [] },
      { package_name: 'b', purl: '', version_count: 5, project_count: 3, is_direct_in_count: 0, versions: [] },
      { package_name: 'c', purl: '', version_count: 3, project_count: 7, is_direct_in_count: 0, versions: [] },
    ];

    const sorted = [...items].sort((a, b) => b.version_count - a.version_count);
    expect(sorted[0].package_name).toBe('b');
    expect(sorted[1].package_name).toBe('c');
    expect(sorted[2].package_name).toBe('a');
  });
});

describe('VersionSkewComponent request ordering', () => {
  let http: HttpTestingController;

  beforeEach(async () => {
    await TestBed.configureTestingModule({
      imports: [VersionSkewComponent],
      providers: [provideHttpClient(), provideHttpClientTesting(), provideRouter([])],
    }).compileComponents();
    http = TestBed.inject(HttpTestingController);
  });

  afterEach(() => {
    http.verify();
    vi.useRealTimers();
  });

  const isVersionSkew = (r: { url: string }) => r.url.endsWith('/stats/version-skew');
  const response = (name: string, page: number, total = 1): VersionSkewResponse => ({
    total_skewed_packages: total,
    page,
    page_size: 50,
    items: [{ package_name: name, purl: '', version_count: 2, project_count: 2,
      is_direct_in_count: 0, versions: [] }],
  });

  it('keeps the new search results when the initial request is still pending', () => {
    const fixture = TestBed.createComponent(VersionSkewComponent);
    fixture.detectChanges();
    const initial = http.expectOne(isVersionSkew);
    vi.useFakeTimers();

    fixture.componentInstance.onSearch('beta');
    vi.advanceTimersByTime(300);
    const current = http.expectOne(isVersionSkew);
    expect(current.request.params.get('search')).toBe('beta');
    expect(initial.cancelled).toBe(true);

    current.flush(response('beta', 1));
    fixture.detectChanges();
    expect(fixture.componentInstance.data?.items[0].package_name).toBe('beta');
    expect((fixture.nativeElement as HTMLElement).querySelector('.skew-row')?.textContent).toContain('beta');
  });

  it('cancels an older page when the user requests another page', () => {
    const fixture = TestBed.createComponent(VersionSkewComponent);
    fixture.detectChanges();
    http.expectOne(isVersionSkew).flush(response('first', 1, 150));

    fixture.componentInstance.goToPage(2);
    const older = http.expectOne(isVersionSkew);
    expect(older.request.params.get('page')).toBe('2');
    fixture.componentInstance.goToPage(3);
    const current = http.expectOne(isVersionSkew);
    expect(current.request.params.get('page')).toBe('3');
    expect(older.cancelled).toBe(true);

    current.flush(response('third', 3, 150));
    fixture.detectChanges();
    expect((fixture.nativeElement as HTMLElement).querySelector('.skew-row')?.textContent).toContain('third');
    expect((fixture.nativeElement as HTMLElement).querySelector('.page-info')?.textContent).toContain('Page 3 of 3');
  });

  it('cancels the page request and search debounce when destroyed', () => {
    const fixture = TestBed.createComponent(VersionSkewComponent);
    fixture.detectChanges();
    const pending = http.expectOne(isVersionSkew);
    vi.useFakeTimers();

    fixture.componentInstance.onSearch('beta');
    fixture.destroy();
    vi.advanceTimersByTime(300);

    expect(pending.cancelled).toBe(true);
    http.expectNone(isVersionSkew);
  });
});

