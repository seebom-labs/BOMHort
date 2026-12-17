import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideHttpClient } from '@angular/common/http';
import { provideHttpClientTesting, HttpTestingController } from '@angular/common/http/testing';
import { provideRouter } from '@angular/router';
import { Subject } from 'rxjs';
import { ApiService } from '../../core/api.service';
import { DependencySearchResponse } from '../../core/api.models';
import { PackageSearchComponent } from './package-search.component';

describe('PackageSearchComponent', () => {
  let component: PackageSearchComponent;
  let fixture: ComponentFixture<PackageSearchComponent>;
  let httpMock: HttpTestingController;

  const response = (query: string, total: number) => ({
    total_results: total,
    page: 1,
    page_size: 20,
    query,
    items: []
  });

  beforeEach(async () => {
    await TestBed.configureTestingModule({
      imports: [PackageSearchComponent],
      providers: [provideHttpClient(), provideHttpClientTesting(), provideRouter([])]
    }).compileComponents();

    fixture = TestBed.createComponent(PackageSearchComponent);
    component = fixture.componentInstance;
    httpMock = TestBed.inject(HttpTestingController);
    fixture.detectChanges();
    vi.useFakeTimers();
  });

  afterEach(() => {
    httpMock.verify();
    vi.useRealTimers();
  });

  it('should cancel the in-flight request when the query changes (#488)', () => {
    component.onSearchChange('kube');
    vi.advanceTimersByTime(300);
    const first = httpMock.expectOne('/api/v1/packages/search?q=kube&page=1&page_size=20');

    component.onSearchChange('kubernetes');
    vi.advanceTimersByTime(300);
    expect(first.cancelled).toBe(true);

    const second = httpMock.expectOne('/api/v1/packages/search?q=kubernetes&page=1&page_size=20');
    second.flush(response('kubernetes', 7));

    expect(component.data!.query).toBe('kubernetes');
    expect(component.data!.total_results).toBe(7);
    expect(component.loading).toBe(false);
  });

  it('should ignore stale out-of-order response when newer response resolves first (#488)', () => {
    const api = TestBed.inject(ApiService);
    const first$ = new Subject<DependencySearchResponse>();
    const second$ = new Subject<DependencySearchResponse>();
    const spy = vi.spyOn(api, 'searchPackages')
      .mockReturnValueOnce(first$)
      .mockReturnValueOnce(second$);

    component.searchQuery = 'kube';
    component.onSearchChange('kube');
    vi.advanceTimersByTime(300);
    expect(spy).toHaveBeenCalledWith('kube', 1, 20);
    expect(first$.observed).toBe(true);

    component.searchQuery = 'kubernetes';
    component.onSearchChange('kubernetes');
    vi.advanceTimersByTime(300);
    expect(spy).toHaveBeenCalledWith('kubernetes', 1, 20);
    expect(first$.observed).toBe(false);
    expect(second$.observed).toBe(true);

    second$.next({
      ...response('kubernetes', 7),
      items: [{ package_name: 'kubernetes', purl: 'pkg:generic/kubernetes', project_count: 7, versions: ['1.30.0'], projects: [] }]
    });
    second$.complete();
    fixture.detectChanges();

    // Resolving the stale Subject afterward must not overwrite newer state or DOM.
    first$.next({
      ...response('kube', 99),
      items: [{ package_name: 'kube-stale', purl: 'pkg:generic/kube', project_count: 99, versions: ['0.1.0'], projects: [] }]
    });
    first$.complete();
    fixture.detectChanges();

    expect(component.data!.query).toBe('kubernetes');
    expect(component.data!.total_results).toBe(7);
    expect(component.loading).toBe(false);
    const text = fixture.nativeElement.textContent as string;
    expect(text).toContain('7 packages found');
    expect(text).toContain('kubernetes');
    expect(text).not.toContain('kube-stale');
    expect(text).not.toContain('99 packages found');
  });

  it('should page through the same stream and cancel superseded page requests', () => {
    component.searchQuery = 'kube';
    component.onSearchChange('kube');
    vi.advanceTimersByTime(300);
    httpMock.expectOne('/api/v1/packages/search?q=kube&page=1&page_size=20').flush(response('kube', 60));

    component.goToPage(2);
    const page2 = httpMock.expectOne('/api/v1/packages/search?q=kube&page=2&page_size=20');

    component.goToPage(3);
    expect(page2.cancelled).toBe(true);
    httpMock.expectOne('/api/v1/packages/search?q=kube&page=3&page_size=20').flush({ ...response('kube', 60), page: 3 });
    expect(component.currentPage).toBe(3);
    expect(component.data!.page).toBe(3);

    // New search term resets pagination back to page 1.
    component.searchQuery = 'react';
    component.onSearchChange('react');
    vi.advanceTimersByTime(300);
    httpMock.expectOne('/api/v1/packages/search?q=react&page=1&page_size=20').flush(response('react', 2));
    expect(component.currentPage).toBe(1);
    expect(component.data!.query).toBe('react');
  });

  it('should clear data, stop loading, and keep stream alive after an error', () => {
    component.onSearchChange('kube');
    vi.advanceTimersByTime(300);
    httpMock.expectOne('/api/v1/packages/search?q=kube&page=1&page_size=20').flush('boom', { status: 500, statusText: 'err' });
    expect(component.loading).toBe(false);

    component.onSearchChange('kubernetes');
    vi.advanceTimersByTime(300);
    httpMock.expectOne('/api/v1/packages/search?q=kubernetes&page=1&page_size=20').flush(response('kubernetes', 3));
    expect(component.data!.query).toBe('kubernetes');

    component.onSearchChange('k');
    vi.advanceTimersByTime(300);
    expect(component.data).toBeNull();
    expect(component.loading).toBe(false);
  });
});
