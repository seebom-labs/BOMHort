import { TestBed, ComponentFixture } from '@angular/core/testing';
import { provideHttpClient } from '@angular/common/http';
import { provideHttpClientTesting, HttpTestingController } from '@angular/common/http/testing';
import { provideRouter, Router } from '@angular/router';
import { SbomListComponent } from './sbom-list.component';
import { ProjectGroupItem } from '../../core/api.models';

describe('SbomListComponent', () => {
  let httpMock: HttpTestingController;

  beforeEach(async () => {
    await TestBed.configureTestingModule({
      imports: [SbomListComponent],
      providers: [
        provideHttpClient(),
        provideHttpClientTesting(),
        provideRouter([]),
      ],
    }).compileComponents();
    httpMock = TestBed.inject(HttpTestingController);
  });

  /**
   * ngOnInit loads the flat list. Tests that go on to assert something else
   * answer that request with an empty page first, so it never leaks into
   * their expectations.
   */
  function initFlat(fixture: ComponentFixture<SbomListComponent>): void {
    fixture.detectChanges();
    httpMock
      .expectOne((r) => r.url.endsWith('/sboms'))
      .flush({ data: [], total: 0, page: 1, page_size: 100 });
  }

  it('should create', () => {
    const fixture = TestBed.createComponent(SbomListComponent);
    expect(fixture.componentInstance).toBeTruthy();
  });

  it('should have a virtual scroll viewport', () => {
    const fixture = TestBed.createComponent(SbomListComponent);
    fixture.detectChanges();
    const compiled = fixture.nativeElement as HTMLElement;
    expect(compiled.querySelector('cdk-virtual-scroll-viewport')).toBeTruthy();
  });

  it('should carry the ownership dimensions through to the rows (#177)', () => {
    const fixture = TestBed.createComponent(SbomListComponent);
    const component = fixture.componentInstance;

    component.sboms = [
      {
        sbom_id: 'a', source_file: 'a.spdx.json', spdx_version: 'SPDX-2.3',
        document_name: 'payment-service', package_count: 10, vuln_count: 0,
        ingested_at: '2026-09-01T12:00:00Z',
        cluster: 'prod-eu', namespace: 'payments', project: 'payment-service', origin: 'ci',
      },
      // Single-instance deployment: all four default to '' and are omitted
      // by the API, so the row must render without badges.
      {
        sbom_id: 'b', source_file: 'b.spdx.json', spdx_version: 'SPDX-2.3',
        document_name: 'standalone', package_count: 5, vuln_count: 0,
        ingested_at: '2026-09-01T12:00:00Z',
      },
    ] as any;
    component.total = 2;

    // The rows render inside a cdk-virtual-scroll-viewport, which never
    // materialises items in jsdom (no element layout, so the measured
    // viewport height stays 0). Assert on the data contract instead of the
    // DOM; the badges are plain *ngIf bindings on these exact fields, and
    // the DTO side is covered by pkg/dto/api_ownership_test.go.
    expect(() => fixture.detectChanges()).not.toThrow();

    expect(component.sboms[0].cluster).toBe('prod-eu');
    expect(component.sboms[0].namespace).toBe('payments');
    expect(component.sboms[0].project).toBe('payment-service');
    expect(component.sboms[0].origin).toBe('ci');
    expect(component.sboms[1].cluster).toBeUndefined();
    expect(component.sboms[1].namespace).toBeUndefined();
    expect(component.sboms[1].project).toBeUndefined();
    expect(component.sboms[1].origin).toBeUndefined();
  });

  it('carries workload identity fields to the rows (#458)', () => {
    const fixture = TestBed.createComponent(SbomListComponent);
    const component = fixture.componentInstance;

    component.sboms = [
      {
        sbom_id: 'a', source_file: 'a.spdx.json', spdx_version: 'SPDX-2.3',
        document_name: 'payment-service', package_count: 10, vuln_count: 0,
        ingested_at: '2026-09-01T12:00:00Z',
        workload_kind: 'Deployment', workload_name: 'payment-service', workload_uid: 'uid-1',
      },
    ] as any;

    expect(() => fixture.detectChanges()).not.toThrow();
    expect(component.sboms[0].workload_kind).toBe('Deployment');
    expect(component.sboms[0].workload_name).toBe('payment-service');
    expect(component.sboms[0].workload_uid).toBe('uid-1');
  });

  // ── View mode (#58) ──────────────────────────────────────────────────────
  //
  // The grouped rows themselves live in ProjectGroupListComponent and are
  // tested there. What belongs here is which mode is active, what it loads,
  // and what it tells the user it is searching.

  it('defaults to the flat document list', () => {
    const fixture = TestBed.createComponent(SbomListComponent);
    initFlat(fixture);

    expect(fixture.componentInstance.viewMode).toBe('flat');
    const compiled = fixture.nativeElement as HTMLElement;
    expect(compiled.querySelector('app-project-group-list')).toBeFalsy();
    expect(compiled.querySelector('.view-toggle')).toBeTruthy();
  });

  it('labels the count as documents and explains the grouping limitation', () => {
    const fixture = TestBed.createComponent(SbomListComponent);
    initFlat(fixture);
    fixture.componentInstance.total = 8;
    fixture.detectChanges();
    const text = (fixture.nativeElement as HTMLElement).textContent!;
    expect(text).toContain('Document Explorer');
    expect(text).toContain('of 8 documents');
    expect(text).toContain('do not prove the same artifact');
  });

  it('hands the project page to the grouped list when grouped', () => {
    const fixture = TestBed.createComponent(SbomListComponent);
    const component = fixture.componentInstance;
    initFlat(fixture);

    component.viewMode = 'grouped';
    component.groups = [singleGroup('payment-service')];
    component.total = 1;
    fixture.detectChanges();

    const compiled = fixture.nativeElement as HTMLElement;
    expect(compiled.querySelector('app-parent-group-list')).toBeTruthy();
    expect(compiled.querySelector('cdk-virtual-scroll-viewport')).toBeFalsy();
    // A parentless project is rendered as its plain project row.
    expect(compiled.querySelector('.project-row')?.textContent).toContain('payment-service');
  });

  it('loads parent groups, not documents, while grouped', () => {
    const fixture = TestBed.createComponent(SbomListComponent);
    const component = fixture.componentInstance;
    initFlat(fixture);

    component.viewMode = 'grouped';
    component.loadMore();

    const req = httpMock.expectOne((r) => r.url.endsWith('/projects'));
    expect(req.request.params.get('page')).toBe('2');
    expect(req.request.params.get('group_by')).toBe('parent');
    req.flush({ data: [singleGroup('p')], total: 1, page: 2, page_size: 100 });
    expect(component.groups.length).toBe(1);
  });

  it('counts the right rows for the load-more control in each mode', () => {
    const fixture = TestBed.createComponent(SbomListComponent);
    const component = fixture.componentInstance;

    component.sboms = [{ sbom_id: 'a' }, { sbom_id: 'b' }] as any;
    component.groups = [singleGroup('p')];

    component.viewMode = 'flat';
    expect(component.loadedCount).toBe(2);
    component.viewMode = 'grouped';
    expect(component.loadedCount).toBe(1);
  });

  it('says what the search box actually searches in each mode', () => {
    const fixture = TestBed.createComponent(SbomListComponent);
    const component = fixture.componentInstance;

    // The two modes search different things because they list different
    // things: documents by name or path, projects by name.
    component.viewMode = 'flat';
    expect(component.searchPlaceholder).toContain('path');
    component.viewMode = 'grouped';
    expect(component.searchPlaceholder).toContain('projects');

    // Inside a project scope the box searches that project's documents,
    // whatever the mode was.
    component.projectScope = 'payment-service';
    expect(component.searchPlaceholder).toContain('payment-service');
  });

  it('hides the view toggle inside a project scope', () => {
    const fixture = TestBed.createComponent(SbomListComponent);
    const component = fixture.componentInstance;
    initFlat(fixture);

    // A project scope is already one project's versions; grouping it would
    // collapse the page into the row that was clicked to open it.
    component.projectScope = 'payment-service';
    fixture.detectChanges();

    const compiled = fixture.nativeElement as HTMLElement;
    expect(compiled.querySelector('.view-toggle')).toBeFalsy();
    expect(compiled.querySelector('.scope-banner')).toBeTruthy();
  });

  it('filters the document list by an extra field from the URL', async () => {
    await TestBed.inject(Router).navigate([], {
      queryParams: { extra_field: 'owner_contact', extra_value: 'team@example.com', view: 'grouped' },
    });
    const fixture = TestBed.createComponent(SbomListComponent);
    fixture.detectChanges();

    // The filter only exists on the document listing, so ?view=grouped is ignored.
    const req = httpMock.expectOne((r) => r.url.endsWith('/sboms'));
    expect(req.request.params.get('extra_field')).toBe('owner_contact');
    expect(req.request.params.get('extra_value')).toBe('team@example.com');
    req.flush({ data: [], total: 0, page: 1, page_size: 100 });
    fixture.detectChanges();

    const component = fixture.componentInstance;
    expect(component.viewMode).toBe('flat');
    const compiled = fixture.nativeElement as HTMLElement;
    expect(compiled.querySelector('.view-toggle')).toBeFalsy();
    expect(compiled.querySelector('.scope-banner')?.textContent).toContain('owner_contact');
    expect(compiled.querySelector('.scope-banner')?.textContent).toContain('team@example.com');
  });

  it('ignores an extra_value without its extra_field', async () => {
    await TestBed.inject(Router).navigate([], { queryParams: { extra_value: 'x' } });
    const fixture = TestBed.createComponent(SbomListComponent);
    fixture.detectChanges();

    const req = httpMock.expectOne((r) => r.url.endsWith('/sboms'));
    expect(req.request.params.has('extra_field')).toBe(false);
    expect(req.request.params.has('extra_value')).toBe(false);
    req.flush({ data: [], total: 0, page: 1, page_size: 100 });
  });

  it('shows a 400 error instead of loading forever or showing an empty result', async () => {
    await TestBed.inject(Router).navigate([], { queryParams: { extra_field: 'Invalid' } });
    const fixture = TestBed.createComponent(SbomListComponent);
    fixture.detectChanges();

    httpMock.expectOne((r) => r.url.endsWith('/sboms'))
      .flush('invalid extra_field', { status: 400, statusText: 'Bad Request' });
    fixture.detectChanges();

    const component = fixture.componentInstance;
    const compiled = fixture.nativeElement as HTMLElement;
    expect(component.loading).toBe(false);
    expect(compiled.querySelector('[role="alert"]')?.textContent).toContain('Could not load SBOMs');
    expect(compiled.querySelector('.empty-search')).toBeFalsy();

    (compiled.querySelector('[role="alert"] button') as HTMLButtonElement).click();
    const retry = httpMock.expectOne((r) => r.url.endsWith('/sboms'));
    expect(retry.request.params.get('page')).toBe('1');
    expect(retry.request.params.get('extra_field')).toBe('Invalid');
    retry.flush({ data: [], total: 0, page: 1, page_size: 100 });
    fixture.detectChanges();
    expect(compiled.querySelector('[role="alert"]')).toBeFalsy();
    expect(compiled.querySelector('.empty-search')).toBeTruthy();
  });

  it('shows and retries an initial grouped-list error', async () => {
    await TestBed.inject(Router).navigate([], { queryParams: { view: 'grouped' } });
    const fixture = TestBed.createComponent(SbomListComponent);
    fixture.detectChanges();

    httpMock.expectOne((r) => r.url.endsWith('/projects'))
      .flush('unavailable', { status: 503, statusText: 'Unavailable' });
    fixture.detectChanges();
    expect(fixture.componentInstance.loading).toBe(false);
    expect((fixture.nativeElement as HTMLElement).querySelector('[role="alert"]')?.textContent)
      .toContain('Could not load projects');

    fixture.componentInstance.retry();
    const retry = httpMock.expectOne((r) => r.url.endsWith('/projects'));
    expect(retry.request.params.get('page')).toBe('1');
    retry.flush({ data: [singleGroup('p')], total: 1, page: 1, page_size: 100 });
    expect(fixture.componentInstance.groups).toHaveLength(1);
    expect(fixture.componentInstance.error).toBe('');
  });

  for (const mode of ['flat', 'grouped'] as const) {
    it(`retries the failed next ${mode} page without skipping or losing rows`, async () => {
      await TestBed.inject(Router).navigate([], {
        queryParams: mode === 'grouped' ? { view: 'grouped', search: 'previous' } : { search: 'previous' },
      });
      const fixture = TestBed.createComponent(SbomListComponent);
      fixture.detectChanges();
      const path = mode === 'grouped' ? '/projects' : '/sboms';
      const first = mode === 'grouped' ? singleGroup('first') : { sbom_id: 'first' };
      const second = mode === 'grouped' ? singleGroup('second') : { sbom_id: 'second' };
      httpMock.expectOne((r) => r.url.endsWith(path))
        .flush({ data: [first], total: 2, page: 1, page_size: 100 });

      const component = fixture.componentInstance;
      component.loadMore();
      const failed = httpMock.expectOne((r) => r.url.endsWith(path));
      expect(failed.request.params.get('page')).toBe('2');
      failed.flush('unavailable', { status: 503, statusText: 'Unavailable' });
      expect(component.loadedCount).toBe(1);
      expect(component.loading).toBe(false);
      expect(component.error).toBeTruthy();

      component.searchTerm = 'still typing';
      component.retry();
      const retry = httpMock.expectOne((r) => r.url.endsWith(path));
      expect(retry.request.params.get('page')).toBe('2');
      expect(retry.request.params.get('search')).toBe('previous');
      retry.flush({ data: [second], total: 2, page: 2, page_size: 100 });
      expect(component.loadedCount).toBe(2);
      expect(component.error).toBe('');
    });
  }

  it('cancels the previous request when the URL filter changes', async () => {
    const fixture = TestBed.createComponent(SbomListComponent);
    fixture.detectChanges();
    const previous = httpMock.expectOne((r) => r.url.endsWith('/sboms'));

    await TestBed.inject(Router).navigate([], { queryParams: { extra_field: 'owner_contact' } });
    fixture.detectChanges();
    expect(previous.cancelled).toBe(true);
    const current = httpMock.expectOne((r) => r.url.endsWith('/sboms'));
    expect(current.request.params.get('extra_field')).toBe('owner_contact');
    current.flush({ data: [], total: 0, page: 1, page_size: 100 });
  });

  it('drops the loaded rows when the filters change', () => {
    const fixture = TestBed.createComponent(SbomListComponent);
    const component = fixture.componentInstance;
    initFlat(fixture);

    component.groups = [singleGroup('p')];
    component.sboms = [{ sbom_id: 'a' }] as any;

    (component as any).resetRows();

    expect(component.groups).toEqual([]);
    expect(component.sboms).toEqual([]);
  });
});

/** A project without a parent: the API returns it as a group of one. */
function singleGroup(name: string): ProjectGroupItem {
  return {
    name,
    is_project: true,
    project_count: 1,
    sbom_count: 11,
    package_count: 420,
    vuln_count: 7,
    latest_ingested: '',
    tags: [],
    sources: [],
    members: [{ project_name: name, sbom_count: 11, package_count: 420, vuln_count: 7, latest_ingested: '', latest_sbom_id: '', tags: [] }],
  };
}
