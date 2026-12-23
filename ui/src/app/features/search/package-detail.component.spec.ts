import { describe, it, expect, beforeEach } from 'vitest';
import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideHttpClient, withInterceptors } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { ActivatedRoute, convertToParamMap, provideRouter } from '@angular/router';
import { of } from 'rxjs';
import { PackageDetailComponent } from './package-detail.component';
import { BlastRadiusResponse } from '../../core/api.models';
import { httpErrorInterceptor } from '../../core/http-error.interceptor';

describe('PackageDetailComponent (Blast Radius)', () => {
  let fixture: ComponentFixture<PackageDetailComponent>;
  let httpMock: HttpTestingController;

  const sample: BlastRadiusResponse = {
    package_name: 'golang.org/x/net',
    total_affected_projects: 2,
    total_affected_sboms: 3,
    severity_distribution: { total: 1, critical: 0, high: 1, medium: 0, low: 0 },
    scope_distribution: { root: 0, direct: 1, transitive: 1, unknown: 0 },
    known_vulnerabilities: [{ id: 'CVE-2024-45338', severity: 'HIGH', fixed_in: 'v0.33.0' }],
    projects: [
      {
        project_name: 'svc-a',
        version: 'v0.17.0',
        sbom_id: 'sbom-a',
        purl: 'pkg:golang/golang.org/x/net@v0.17.0',
        dependency_scope: 'direct',
        dependency_depth: 1,
        known_vulnerabilities: ['CVE-2024-45338'],
      },
      {
        project_name: 'svc-b',
        version: 'v0.21.0',
        sbom_id: 'sbom-b',
        purl: 'pkg:golang/golang.org/x/net@v0.21.0',
        dependency_scope: 'transitive',
        dependency_depth: 2,
      },
    ],
    page: 1,
    page_size: 50,
  };

  beforeEach(async () => {
    await TestBed.configureTestingModule({
      imports: [PackageDetailComponent],
      providers: [
        provideHttpClient(withInterceptors([httpErrorInterceptor])),
        provideHttpClientTesting(),
        provideRouter([]),
        {
          provide: ActivatedRoute,
          useValue: { paramMap: of(convertToParamMap({ name: 'golang.org%2Fx%2Fnet' })) },
        },
      ],
    }).compileComponents();

    fixture = TestBed.createComponent(PackageDetailComponent);
    httpMock = TestBed.inject(HttpTestingController);
  });

  it('renders impact summary, vulnerabilities, scope badges, and CSV export link', () => {
    fixture.detectChanges();
    const req = httpMock.expectOne('/api/v1/blast-radius?package=golang.org/x/net&page=1&page_size=50');
    req.flush(sample);
    fixture.detectChanges();

    const el = fixture.nativeElement as HTMLElement;
    expect(el.textContent).toContain('CVE-2024-45338');
    expect(el.textContent).toContain('direct');
    expect(el.textContent).toContain('transitive');
    expect(el.querySelector('.project-link')?.textContent).toContain('svc-a');
    expect(el.querySelector('.radar-svg')).not.toBeNull();
    const csvLink = el.querySelector('.head .btn') as HTMLAnchorElement;
    expect(csvLink.getAttribute('href')).toContain('/api/v1/blast-radius?package=golang.org/x/net&format=csv');
    httpMock.verify();
  });

  it('keeps appliedVersion and CSV link unchanged when a 400 error is returned through httpErrorInterceptor', () => {
    fixture.detectChanges();
    httpMock.expectOne('/api/v1/blast-radius?package=golang.org/x/net&page=1&page_size=50').flush(sample);
    fixture.detectChanges();

    fixture.componentInstance.versionInput = '>1.0.0';
    fixture.componentInstance.applyVersionFilter();
    const badReq = httpMock.expectOne(
      '/api/v1/blast-radius?package=golang.org/x/net&page=1&page_size=50&version=%3E1.0.0'
    );
    badReq.flush({ error: 'unsupported version operator' }, { status: 400, statusText: 'Bad Request' });
    fixture.detectChanges();

    expect(fixture.componentInstance.appliedVersion).toBe('');
    const csvLink = (fixture.nativeElement as HTMLElement).querySelector('.head .btn') as HTMLAnchorElement;
    expect(csvLink.getAttribute('href')).not.toContain('version=');
    expect((fixture.nativeElement as HTMLElement).textContent).toContain('unsupported version operator');
    httpMock.verify();
  });

  it('cancels the previous in-flight request when a new filter is applied', () => {
    fixture.detectChanges();
    httpMock.expectOne('/api/v1/blast-radius?package=golang.org/x/net&page=1&page_size=50').flush(sample);

    fixture.componentInstance.versionInput = '<0.30.0';
    fixture.componentInstance.applyVersionFilter();
    const first = httpMock.expectOne(
      '/api/v1/blast-radius?package=golang.org/x/net&page=1&page_size=50&version=%3C0.30.0'
    );

    fixture.componentInstance.versionInput = '<0.20.0';
    fixture.componentInstance.applyVersionFilter();
    const second = httpMock.expectOne(
      '/api/v1/blast-radius?package=golang.org/x/net&page=1&page_size=50&version=%3C0.20.0'
    );

    expect(first.cancelled).toBe(true);
    second.flush({ ...sample, total_affected_projects: 1 });
    expect(fixture.componentInstance.appliedVersion).toBe('<0.20.0');
    httpMock.verify();
  });
});
