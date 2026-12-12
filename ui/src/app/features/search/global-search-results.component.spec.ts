import { ComponentFixture, TestBed } from '@angular/core/testing';
import { GlobalSearchResultsComponent } from './global-search-results.component';
import { provideHttpClient } from '@angular/common/http';
import { provideHttpClientTesting, HttpTestingController } from '@angular/common/http/testing';
import { provideRouter, ActivatedRoute } from '@angular/router';
import { BehaviorSubject, Subject } from 'rxjs';
import { ApiService } from '../../core/api.service';
import { GlobalSearchResponse } from '../../core/api.models';

describe('GlobalSearchResultsComponent', () => {
  let component: GlobalSearchResultsComponent;
  let fixture: ComponentFixture<GlobalSearchResultsComponent>;
  let httpMock: HttpTestingController;
  let queryParamsSubj: BehaviorSubject<any>;

  beforeEach(async () => {
    queryParamsSubj = new BehaviorSubject({ get: (k: string) => null });

    await TestBed.configureTestingModule({
      imports: [GlobalSearchResultsComponent],
      providers: [
        provideHttpClient(),
        provideHttpClientTesting(),
        provideRouter([]),
        {
          provide: ActivatedRoute,
          useValue: {
            queryParamMap: queryParamsSubj.asObservable()
          }
        }
      ]
    }).compileComponents();

    fixture = TestBed.createComponent(GlobalSearchResultsComponent);
    component = fixture.componentInstance;
    httpMock = TestBed.inject(HttpTestingController);
    fixture.detectChanges();
  });

  afterEach(() => {
    httpMock.verify();
  });

  it('should create and handle empty query', () => {
    expect(component).toBeTruthy();
    expect(component.query).toBe('');
    expect(component.data).toBeNull();
  });

  it('should fetch results when queryParam changes', () => {
    queryParamsSubj.next({ get: (k: string) => k === 'q' ? 'grpc' : null });
    
    const req = httpMock.expectOne('/api/v1/search?q=grpc&limit=50');
    expect(req.request.method).toBe('GET');
    req.flush({
      query: 'grpc',
      packages: [{ package_name: 'grpc', purl: 'purl', project_count: 5 }],
      total_packages: 1,
      projects: [],
      total_projects: 0,
      vulnerabilities: [],
      total_vulnerabilities: 0,
      licenses: [],
      total_licenses: 0
    });
    
    fixture.detectChanges();
    expect(component.data).toBeTruthy();
    expect(component.data!.total_packages).toBe(1);
    expect(component.isAllEmpty()).toBe(false);
  });

  it('should return true for isAllEmpty when no results', () => {
    queryParamsSubj.next({ get: (k: string) => k === 'q' ? 'empty' : null });
    
    const req = httpMock.expectOne('/api/v1/search?q=empty&limit=50');
    req.flush({
      query: 'empty',
      packages: [],
      total_packages: 0,
      projects: [],
      total_projects: 0,
      vulnerabilities: [],
      total_vulnerabilities: 0,
      licenses: [],
      total_licenses: 0
    });
    
    fixture.detectChanges();
    expect(component.isAllEmpty()).toBe(true);
  });

  it('should cancel the in-flight request when the query changes (#488)', () => {
    queryParamsSubj.next({ get: (k: string) => k === 'q' ? 'kube' : null });
    const first = httpMock.expectOne('/api/v1/search?q=kube&limit=50');

    queryParamsSubj.next({ get: (k: string) => k === 'q' ? 'kubernetes' : null });
    expect(first.cancelled).toBe(true);

    const second = httpMock.expectOne('/api/v1/search?q=kubernetes&limit=50');
    second.flush({
      query: 'kubernetes',
      packages: [],
      total_packages: 7,
      projects: [],
      total_projects: 0,
      vulnerabilities: [],
      total_vulnerabilities: 0,
      licenses: [],
      total_licenses: 0
    });

    expect(component.data!.query).toBe('kubernetes');
    expect(component.data!.total_packages).toBe(7);
    expect(component.loading).toBe(false);
  });

  it('should ignore stale out-of-order response when newer response resolves first (#488)', () => {
    vi.useFakeTimers();
    try {
      const api = TestBed.inject(ApiService);
      const first$ = new Subject<GlobalSearchResponse>();
      const second$ = new Subject<GlobalSearchResponse>();
      const spy = vi.spyOn(api, 'globalSearch')
        .mockReturnValueOnce(first$)
        .mockReturnValueOnce(second$);

      queryParamsSubj.next({ get: (k: string) => k === 'q' ? 'kube' : null });
      vi.advanceTimersByTime(300);
      expect(spy).toHaveBeenCalledWith('kube', 50);
      expect(first$.observed).toBe(true);

      queryParamsSubj.next({ get: (k: string) => k === 'q' ? 'kubernetes' : null });
      vi.advanceTimersByTime(300);
      expect(spy).toHaveBeenCalledWith('kubernetes', 50);
      expect(first$.observed).toBe(false);
      expect(second$.observed).toBe(true);

      second$.next({
        query: 'kubernetes',
        packages: [{ package_name: 'kubernetes', purl: 'pkg:generic/kubernetes', project_count: 7 }],
        total_packages: 7,
        projects: [],
        total_projects: 0,
        vulnerabilities: [],
        total_vulnerabilities: 0,
        licenses: [],
        total_licenses: 0
      });
      second$.complete();
      fixture.detectChanges();

      // Resolving the stale Subject afterward must not overwrite newer results.
      first$.next({
        query: 'kube',
        packages: [{ package_name: 'kube-stale', purl: 'pkg:generic/kube', project_count: 99 }],
        total_packages: 99,
        projects: [],
        total_projects: 0,
        vulnerabilities: [],
        total_vulnerabilities: 0,
        licenses: [],
        total_licenses: 0
      });
      first$.complete();
      fixture.detectChanges();

      expect(component.data!.query).toBe('kubernetes');
      expect(component.data!.total_packages).toBe(7);
      expect(component.loading).toBe(false);
      const text = fixture.nativeElement.textContent as string;
      expect(text).toContain('kubernetes');
      expect(text).not.toContain('kube-stale');
    } finally {
      vi.useRealTimers();
    }
  });

  it('should keep the search stream alive after an error and reset loading on short query', () => {
    queryParamsSubj.next({ get: (k: string) => k === 'q' ? 'kube' : null });
    httpMock.expectOne('/api/v1/search?q=kube&limit=50').flush('boom', { status: 500, statusText: 'err' });
    expect(component.data).toBeNull();
    expect(component.loading).toBe(false);

    queryParamsSubj.next({ get: (k: string) => k === 'q' ? 'kubernetes' : null });
    const req = httpMock.expectOne('/api/v1/search?q=kubernetes&limit=50');
    expect(component.loading).toBe(true);

    // Shortening the query cancels the in-flight request and clears loading.
    queryParamsSubj.next({ get: (k: string) => k === 'q' ? 'k' : null });
    expect(req.cancelled).toBe(true);
    expect(component.loading).toBe(false);
    expect(component.data).toBeNull();
  });
});
