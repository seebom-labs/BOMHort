import { TestBed } from '@angular/core/testing';
import { provideHttpClient } from '@angular/common/http';
import { provideHttpClientTesting, HttpTestingController } from '@angular/common/http/testing';
import { provideRouter } from '@angular/router';
import { RouterTestingHarness } from '@angular/router/testing';
import { provideLocationMocks } from '@angular/common/testing';
import { ProjectDetailComponent, splitPurl } from './project-detail.component';
import { ProjectDetail } from '../../core/api.models';

describe('ProjectDetailComponent', () => {
  let httpMock: HttpTestingController;

  beforeEach(async () => {
    TestBed.resetTestingModule();
    await TestBed.configureTestingModule({
      imports: [ProjectDetailComponent],
      providers: [
        provideHttpClient(),
        provideHttpClientTesting(),
        provideRouter([{ path: 'projects/:name', component: ProjectDetailComponent }]),
        provideLocationMocks(),
      ],
    }).compileComponents();
    httpMock = TestBed.inject(HttpTestingController);
  });

  afterEach(() => httpMock.verify());

  const open = async (name: string) => {
    const harness = await RouterTestingHarness.create('/projects/' + encodeURIComponent(name));
    const component = harness.routeDebugElement!.componentInstance as ProjectDetailComponent;
    return { harness, component };
  };

  const detail = (over: Partial<ProjectDetail> = {}): ProjectDetail => ({
    project_name: 'kubernetes-mcp-server',
    tags: ['podman', 'subprojects'],
    parents: ['podman'],
    related_project_count: 0,
    sbom_count: 11,
    package_count: 3,
    vuln_count: 2,
    critical_vulns: 1,
    high_vulns: 0,
    medium_vulns: 1,
    low_vulns: 0,
    latest_ingested: '2026-09-20T10:00:00Z',
    latest_version: '0.0.60',
    latest_sbom_id: 'sbom-60',
    source_repo: 'https://github.com/containers/kubernetes-mcp-server',
    clusters: [],
    namespaces: [],
    license_breakdown: {},
    children: [],
    ...over,
  });

  /** Answers the three requests the page issues on load. */
  const flushInitial = (name: string, d: ProjectDetail = detail()) => {
    const enc = encodeURIComponent(name);
    httpMock.expectOne((r) => r.url === `/api/v1/projects/${enc}`).flush(d);
    httpMock.expectOne((r) => r.url === `/api/v1/projects/${enc}/sboms`).flush({
      data: [], total: d.sbom_count, page: 1, page_size: 100,
    });
    httpMock.expectOne((r) => r.url === `/api/v1/projects/${enc}/vulnerabilities`).flush([]);
  };

  it('should load the project by its route param and encode the name', async () => {
    const { component, harness } = await open('cncf/kubernetes');
    // The slash is encoded on the wire — unencoded it would be a different
    // API path that does not exist.
    flushInitial('cncf/kubernetes', detail({ project_name: 'cncf/kubernetes', parents: [], tags: [] }));
    harness.detectChanges();

    expect(component.detail?.project_name).toBe('cncf/kubernetes');
    expect(component.notFound).toBe(false);
  });

  it('should show the parent as a link up and the plain groupings as filters', async () => {
    const { harness, component } = await open('kubernetes-mcp-server');
    flushInitial('kubernetes-mcp-server');
    harness.detectChanges();

    const parent = harness.routeNativeElement!.querySelector('a.ctx-chip.parent') as HTMLAnchorElement;
    expect(parent).toBeTruthy();
    expect(parent.getAttribute('href')).toBe('/projects/podman');

    // "podman" is a parent, so it is not repeated among the plain groupings.
    expect(component.otherTags).toEqual(['subprojects']);
    const grouping = harness.routeNativeElement!.querySelector('a.ctx-chip:not(.parent):not(.children)') as HTMLAnchorElement;
    expect(grouping.getAttribute('href')).toBe('/projects?tag=subprojects');
  });

  it('should offer the sub-project list when other projects carry this name as a tag', async () => {
    const { harness } = await open('podman');
    flushInitial('podman', detail({
      project_name: 'podman', tags: [], parents: [], related_project_count: 6,
    }));
    harness.detectChanges();

    const children = harness.routeNativeElement!.querySelector('a.ctx-chip.children') as HTMLAnchorElement;
    expect(children).toBeTruthy();
    // Sub-projects are the existing tag listing, not a new endpoint.
    expect(children.getAttribute('href')).toBe('/projects?tag=podman');

    const tabs = Array.from(harness.routeNativeElement!.querySelectorAll('.tabs button')).map((b) => b.textContent?.trim());
    expect(tabs.some((t) => t?.startsWith('Sub-projects (6)'))).toBe(true);
  });

  it('should show the resolved parent with how it was resolved', async () => {
    const { harness } = await open('argo-cd/argo-workflows');
    flushInitial('argo-cd/argo-workflows', detail({
      project_name: 'argo-cd/argo-workflows', tags: [], parents: [],
      parent: 'argo', parent_source: 'repo', parent_owner: 'argoproj',
    }));
    harness.detectChanges();

    const parent = harness.routeNativeElement!.querySelector('a.ctx-chip.parent.resolved') as HTMLAnchorElement;
    expect(parent).toBeTruthy();
    expect(parent.getAttribute('href')).toBe('/projects/argo');
    expect(parent.getAttribute('title')).toContain('repository owner "argoproj"');
  });

  it('should not repeat a resolved parent the tag hierarchy already shows', async () => {
    const { harness } = await open('kubernetes-mcp-server');
    flushInitial('kubernetes-mcp-server', detail({ parent: 'podman', parent_source: 'tag' }));
    harness.detectChanges();

    expect(harness.routeNativeElement!.querySelectorAll('a.ctx-chip.parent').length).toBe(1);
  });

  it('should list the resolved subprojects as links down', async () => {
    const { harness } = await open('argo');
    flushInitial('argo', detail({
      project_name: 'argo', tags: [], parents: [],
      children: ['argo-cd/argo-rollouts', 'argo-cd/argo-workflows'],
    }));
    harness.detectChanges();

    const links = Array.from(harness.routeNativeElement!.querySelectorAll('a.ctx-chip.children')) as HTMLAnchorElement[];
    expect(links.map((a) => a.textContent?.trim())).toEqual(['↓ argo-cd/argo-rollouts', '↓ argo-cd/argo-workflows']);
    expect(links[1].getAttribute('href')).toBe('/projects/argo-cd%2Fargo-workflows');
  });

  it('should not render a sub-projects tab for a leaf project', async () => {
    const { harness } = await open('kubernetes-mcp-server');
    flushInitial('kubernetes-mcp-server');
    harness.detectChanges();

    const tabs = Array.from(harness.routeNativeElement!.querySelectorAll('.tabs button')).map((b) => b.textContent?.trim());
    expect(tabs.some((t) => t?.startsWith('Sub-projects'))).toBe(false);
  });

  it('should load packages lazily on first tab open, then not again', async () => {
    const { harness, component } = await open('kubernetes-mcp-server');
    flushInitial('kubernetes-mcp-server');
    harness.detectChanges();

    // Header already knows the total without the list.
    expect(component.packagesTotal).toBe(3);

    component.selectPackages();
    httpMock.expectOne((r) => r.url.includes('/packages')).flush({
      data: [{ name: 'libcurl', version: '7.0', purl: 'pkg:generic/libcurl@7.0', sbom_count: 11, vuln_count: 1 }],
      total: 1, page: 1, page_size: 100,
    });
    expect(component.packages.length).toBe(1);

    // Switching away and back must not refetch.
    component.activeTab = 'versions';
    component.selectPackages();
    httpMock.expectNone((r) => r.url.includes('/packages'));
  });

  it('should flag components no advisory source evaluates and list them on click (#634)', async () => {
    const { harness, component } = await open('kubernetes-mcp-server');
    flushInitial('kubernetes-mcp-server', detail({ not_evaluated: { generic_purl: 2, no_purl: 1 } }));
    harness.detectChanges();

    const stat = harness.routeNativeElement!.querySelector('.stat.not-evaluated') as HTMLButtonElement;
    expect(stat.textContent?.trim()).toBe('3 not checked');
    expect(stat.getAttribute('title')).toContain('2: generic PURL, no ecosystem');
    expect(stat.getAttribute('title')).toContain('1: no PURL to look up');

    // The stat opens the Packages tab with the filter on.
    stat.click();
    const req = httpMock.expectOne((r) => r.url.includes('/packages'));
    expect(req.request.params.get('evaluation')).toBe('not_evaluated');
    req.flush({
      data: [{ name: 'postgresql', version: '16.16', purl: 'pkg:generic/postgresql@16.16', sbom_count: 1, vuln_count: 0, not_evaluated: 'generic_purl' }],
      total: 1, page: 1, page_size: 100,
    });
    harness.detectChanges();
    expect(component.activeTab).toBe('packages');
    // Virtual-scroll rows do not render in jsdom; the row badge reads these.
    expect(component.packages[0].not_evaluated).toBe('generic_purl');
    expect(component.notEvaluatedTitle('generic_purl')).toContain('generic PURL, no ecosystem');
    const toggle = harness.routeNativeElement!.querySelector('.filter-toggle input') as HTMLInputElement;
    await harness.fixture.whenStable();
    expect(toggle.checked).toBe(true);

    // Turning the filter off lists every component again.
    toggle.click();
    harness.detectChanges();
    const all = httpMock.expectOne((r) => r.url.includes('/packages'));
    expect(all.request.params.has('evaluation')).toBe(false);
    all.flush({
      data: [{ name: 'busybox', version: '1.37.0-r30', purl: 'pkg:apk/alpine/busybox@1.37.0-r30', sbom_count: 1, vuln_count: 0 }],
      total: 1, page: 1, page_size: 100,
    });
    expect(component.notEvaluatedOnly).toBe(false);
    expect(component.packages[0].not_evaluated).toBeUndefined();
  });

  it('should not show the not-checked count or filter when every component is evaluated', async () => {
    const { harness, component } = await open('kubernetes-mcp-server');
    flushInitial('kubernetes-mcp-server', detail({ not_evaluated: {} }));
    harness.detectChanges();
    expect(harness.routeNativeElement!.querySelector('.stat.not-evaluated')).toBeNull();

    component.selectPackages();
    const req = httpMock.expectOne((r) => r.url.includes('/packages'));
    expect(req.request.params.has('evaluation')).toBe(false);
    req.flush({ data: [], total: 0, page: 1, page_size: 100 });
    harness.detectChanges();
    expect(harness.routeNativeElement!.querySelector('.filter-toggle')).toBeNull();
  });

  it('groups separate documents by product version across pages without counting documents as versions', async () => {
    const { harness, component } = await open('argo');
    const doc = (id: string, version: string, inspected = false) => ({
      sbom_id: id, source_file: `${id}.json`, document_name: 'argo', document_version: version,
      spdx_version: inspected ? 'CycloneDX-1.6' : 'SPDX-2.3', crypto_inspected: inspected,
      crypto_asset_count: inspected ? 0 : undefined, package_count: 1, vuln_count: 0, ingested_at: '',
    });
    httpMock.expectOne('/api/v1/projects/argo').flush(detail({ project_name: 'argo', sbom_count: 4 }));
    httpMock.expectOne(r => r.url === '/api/v1/projects/argo/sboms').flush({
      data: [doc('sbom', 'v1'), doc('other', 'v2'), doc('unknown', '')], total: 4, page: 1, page_size: 100,
    });
    httpMock.expectOne('/api/v1/projects/argo/vulnerabilities').flush([]);
    harness.detectChanges();

    expect(harness.routeNativeElement!.querySelector('.header .badge')?.textContent).toContain('4 documents');
    expect(harness.routeNativeElement!.textContent).toContain('Documents (4)');
    component.loadMoreSboms();
    const req = httpMock.expectOne(r => r.url === '/api/v1/projects/argo/sboms');
    expect(req.request.params.get('page')).toBe('2');
    req.flush({ data: [doc('cbom', 'v1', true)], total: 4, page: 2, page_size: 100 });
    const rows = component.documentRows;
    expect(rows.map(row => row.kind === 'version' ? row.version : row.document.sbom_id))
      .toEqual(['v1', 'sbom', 'cbom', 'v2', 'other', '', 'unknown']);
    expect(rows.filter(row => row.kind === 'document').length).toBe(4);
    component.activeTab = 'versions';
    harness.detectChanges();
    expect(harness.routeNativeElement!.textContent).toContain('Matching versions do not prove the same artifact');
  });

  it('should render not-found when the detail call fails', async () => {
    const { harness, component } = await open('nope');
    httpMock.expectOne((r) => r.url === '/api/v1/projects/nope')
      .flush({ error: 'Project not found' }, { status: 404, statusText: 'Not Found' });
    // forkJoin fails as a whole and unsubscribes the siblings; the testing
    // controller still tracks them as open, so they are acknowledged here
    // rather than flushed (a cancelled request cannot be flushed).
    httpMock.match((r) => r.url.includes('/sboms') || r.url.includes('/vulnerabilities'));
    harness.detectChanges();

    expect(component.notFound).toBe(true);
    expect(component.detail).toBeNull();
    expect(harness.routeNativeElement!.querySelector('.not-found')).toBeTruthy();
  });

  it('should open on the overview and derive its KPIs from the read model and the vuln rows', async () => {
    const { harness, component } = await open('kubernetes-mcp-server');
    const enc = 'kubernetes-mcp-server';
    httpMock.expectOne((r) => r.url === `/api/v1/projects/${enc}`).flush(detail({
      sbom_count: 3,
      license_breakdown: { permissive: 40, copyleft: 2, unapproved: 4, unknown: 1 },
    }));
    httpMock.expectOne((r) => r.url === `/api/v1/projects/${enc}/sboms`).flush({ data: [], total: 3, page: 1, page_size: 100 });
    const vuln = (id: string, over: object = {}) => ({
      vuln_id: id, severity: 'HIGH', purl: 'pkg:golang/x@1', summary: '', fixed_version: '',
      source_file: '', discovered_at: '', affected_sboms: 1, ...over,
    });
    httpMock.expectOne((r) => r.url === `/api/v1/projects/${enc}/vulnerabilities`).flush([
      vuln('CVE-1', { affected_sboms: 3 }),
      vuln('CVE-2', { vex_status: 'not_affected' }),
      vuln('CVE-3', { vex_status: 'affected', affected_sboms: 3 }),
    ]);
    harness.detectChanges();

    expect(component.activeTab).toBe('overview');
    // Only not_affected suppresses; an explicit "affected" statement does not.
    expect(component.suppressedVulns).toBe(1);
    expect(component.effectiveVulns).toBe(2);
    expect(component.inEveryVersion).toBe(2);
    // Findings = everything that is not permissive.
    // Not-approved licenses are violations just like copyleft.
    expect(component.licenseViolations).toBe(7);
    expect(component.licenseSegments.map((s) => s.value)).toEqual([40, 2, 4, 1]);
    expect(component.vexSegments.length).toBe(2);

    const el = harness.routeNativeElement!;
    expect(el.querySelectorAll('.kpi-card').length).toBeGreaterThanOrEqual(5);
    expect(el.querySelectorAll('app-donut-chart').length).toBe(3);
  });

  it('should tell two versions of one package apart and count distinct vulnerability ids', async () => {
    const { harness, component } = await open('cni');
    const enc = 'cni';
    httpMock.expectOne((r) => r.url === `/api/v1/projects/${enc}`).flush(detail({ project_name: 'cni', sbom_count: 1, vuln_count: 3 }));
    httpMock.expectOne((r) => r.url === `/api/v1/projects/${enc}/sboms`).flush({ data: [], total: 1, page: 1, page_size: 100 });
    const vuln = (id: string, purl: string) => ({
      vuln_id: id, severity: 'HIGH', purl, summary: '', fixed_version: '',
      source_file: '', discovered_at: '', affected_sboms: 1,
    });
    // An SBOM generated from go.sum lists the same module twice; OSV then
    // reports the same advisory once per version.
    httpMock.expectOne((r) => r.url === `/api/v1/projects/${enc}/vulnerabilities`).flush([
      vuln('GHSA-4374', 'pkg:golang/golang.org/x/net@v0.0.0-20201006153459-a7d1128ccaa0'),
      vuln('GHSA-4374', 'pkg:golang/golang.org/x/net@v0.0.0-20210428140749-89ef3d95e781'),
      vuln('GO-2023-1', 'pkg:golang/stdlib@v1.14'),
    ]);
    harness.detectChanges();

    expect(component.distinctVulnIds).toBe(2);
    expect(component.vulnRows.map((v) => v.pkg_version)).toEqual([
      'v0.0.0-20201006153459-a7d1128ccaa0',
      'v0.0.0-20210428140749-89ef3d95e781',
      'v1.14',
    ]);
    const el = harness.routeNativeElement!;
    const distinct = el.querySelector('.stat.distinct-ids') as HTMLButtonElement;
    expect(distinct.textContent).toContain('2 distinct IDs');
    distinct.click();
    harness.detectChanges();
    expect(component.activeTab).toBe('vulns');
    expect(el.querySelector('.vuln-hint')?.textContent).toContain('3 findings across 2 distinct vulnerability IDs');
  });

  it('should split PURLs into a display name and version', () => {
    expect(splitPurl('pkg:golang/golang.org/x/net@v0.17.0')).toEqual({ pkg_name: 'golang.org/x/net', pkg_version: 'v0.17.0' });
    expect(splitPurl('pkg:npm/%40angular/core@17.0.0?foo=bar#sub')).toEqual({ pkg_name: '@angular/core', pkg_version: '17.0.0' });
    expect(splitPurl('pkg:generic/containernetworking%2Fcni@v1.1.1')).toEqual({ pkg_name: 'containernetworking/cni', pkg_version: 'v1.1.1' });
    expect(splitPurl('pkg:golang/example.com/m')).toEqual({ pkg_name: 'example.com/m', pkg_version: '' });
    expect(splitPurl('')).toEqual({ pkg_name: '', pkg_version: '' });
  });

  it('should render README badges and generate copyable markdown', async () => {
    const { harness, component } = await open('payment-service');
    flushInitial('payment-service', detail({ project_name: 'payment-service' }));
    harness.detectChanges();

    expect(component.vulnBadgeUrl).toBe('/api/v1/badges/projects/payment-service/vulnerabilities.svg');
    expect(component.licenseBadgeUrl).toBe('/api/v1/badges/projects/payment-service/licenses.svg');
    expect(component.badgesMarkdown).toContain('[![Vulnerabilities]');
    expect(component.badgesMarkdown).toContain('/api/v1/badges/projects/payment-service/vulnerabilities.svg');
    expect(component.badgesMarkdown).toContain('[![Licenses]');
    expect(component.badgesMarkdown).toContain('/api/v1/badges/projects/payment-service/licenses.svg');

    const el = harness.routeNativeElement!;
    const card = el.querySelector('.badges-card');
    expect(card).toBeTruthy();
    const imgs = card?.querySelectorAll('img');
    expect(imgs?.length).toBe(2);
    expect(imgs?.[0].getAttribute('src')).toBe(component.vulnBadgeUrl);
    expect(imgs?.[1].getAttribute('src')).toBe(component.licenseBadgeUrl);

    const hint = card?.querySelector('.badges-hint');
    expect(hint?.textContent).toContain('(needs BADGES_PUBLIC=true when auth is on)');

    // Clipboard success
    let writeTextPromise = Promise.resolve();
    Object.assign(navigator, {
      clipboard: {
        writeText: vi.fn().mockImplementation(() => writeTextPromise),
      },
    });
    component.copyBadgesMarkdown();
    await writeTextPromise;
    expect(component.copyState).toBe('copied');
    expect(component.copiedBadges).toBe(true);

    // Clipboard failure
    const rejectPromise = Promise.reject(new Error('Permission denied'));
    navigator.clipboard.writeText = vi.fn().mockReturnValue(rejectPromise);
    component.copyBadgesMarkdown();
    try { await rejectPromise; } catch {}
    await Promise.resolve();
    expect(component.copyState).toBe('failed');
    expect(component.copiedBadges).toBe(false);
  });

  it('shows overdue SLA KPI card linked to project overdue findings', async () => {
    const { harness } = await open('kubernetes-mcp-server');
    flushInitial('kubernetes-mcp-server', detail({ overdue_count: 3, due_within_7d_count: 1 }));
    harness.detectChanges();

    const link = harness.routeNativeElement!.querySelector('a.kpi-card.warn') as HTMLAnchorElement;
    expect(link).toBeTruthy();
    expect(link.getAttribute('href')).toContain('/vulnerabilities');
    expect(link.getAttribute('href')).toContain('status=overdue');
    expect(link.getAttribute('href')).toContain('project=kubernetes-mcp-server');
    expect(link.textContent).toContain('3');
  });
});






