import { TestBed } from '@angular/core/testing';
import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { provideRouter } from '@angular/router';
import { ActivatedRoute } from '@angular/router';
import { SbomDetailComponent } from './sbom-detail.component';

describe('SbomDetailComponent', () => {
  beforeEach(async () => {
    await TestBed.configureTestingModule({
      imports: [SbomDetailComponent],
      providers: [
        provideHttpClient(),
        provideHttpClientTesting(),
        provideRouter([]),
        {
          provide: ActivatedRoute,
          useValue: {
            snapshot: {
              paramMap: {
                get: (key: string) => key === 'id' ? 'test-sbom-123' : null,
              },
            },
          },
        },
      ],
    }).compileComponents();
  });

  it('should create', () => {
    const fixture = TestBed.createComponent(SbomDetailComponent);
    const component = fixture.componentInstance;
    expect(component).toBeTruthy();
  });

  it('should show loading initially', () => {
    const fixture = TestBed.createComponent(SbomDetailComponent);
    fixture.detectChanges();
    const compiled = fixture.nativeElement as HTMLElement;
    expect(compiled.querySelector('.loading')?.textContent).toContain('Loading');
  });

  // #634: a zero vulnerability count does not cover packages nothing checked.
  const loadWith = (notEvaluated: Record<string, number> | undefined) => {
    const fixture = TestBed.createComponent(SbomDetailComponent);
    const http = TestBed.inject(HttpTestingController);
    fixture.detectChanges();
    http.expectOne('/api/v1/sboms/test-sbom-123/detail').flush({
      sbom_id: 'test-sbom-123', source_file: 'pg.cdx.json', spdx_version: 'CycloneDX-1.6', document_name: 'postgres',
      package_count: 3, vuln_count: 0, ingested_at: '2026-12-08T10:00:00Z',
      critical_vulns: 0, high_vulns: 0, medium_vulns: 0, low_vulns: 0, not_evaluated: notEvaluated,
    });
    for (const r of http.match(() => true)) r.flush([]);
    fixture.detectChanges();
    return fixture.nativeElement as HTMLElement;
  };

  it('should count the packages no advisory source evaluates', () => {
    const stat = loadWith({ generic_purl: 1, no_ecosystem: 1 }).querySelector('.stat.not-evaluated') as HTMLElement;
    expect(stat.textContent?.trim()).toBe('2 not checked');
    expect(stat.getAttribute('title')).toContain('1: generic PURL, no ecosystem');
    expect(stat.getAttribute('title')).toContain('1: no advisory source for this PURL type');
  });

  it('should not show the not-checked count when every package is evaluated', () => {
    expect(loadWith({}).querySelector('.stat.not-evaluated')).toBeNull();
    TestBed.inject(HttpTestingController).verify();
  });

  it('should default to vulns tab', () => {
    const fixture = TestBed.createComponent(SbomDetailComponent);
    const component = fixture.componentInstance;
    expect(component.activeTab).toBe('vulns');
  });

  function loadSoftware(): void {
    const http = TestBed.inject(HttpTestingController);
    http.expectOne(req => req.url.endsWith('/sboms/test-sbom-123/detail')).flush({
      sbom_id: 'test-sbom-123', source_file: 'test.json', document_name: 'test',
      package_count: 0, vuln_count: 0,
    });
    for (const suffix of ['vulnerabilities', 'licenses', 'dependencies', 'vex']) {
      http.expectOne(req => req.url.endsWith('/sboms/test-sbom-123/' + suffix)).flush([]);
    }
    http.expectOne(req => req.url.endsWith('/packages/archived')).flush([]);
  }

  function cryptoRequest(page = 1) {
    return TestBed.inject(HttpTestingController).expectOne(req =>
      req.url.endsWith('/sboms/test-sbom-123/crypto') && req.params.get('page') === String(page));
  }

  it('opens inspected documents on cryptography and keeps software tabs available', () => {
    const fixture = TestBed.createComponent(SbomDetailComponent);
    fixture.detectChanges();
    loadSoftware();
    cryptoRequest().flush({ inspected: true, total: 1, page: 1, page_size: 50, data: [
      { ref: 'a', name: 'RSA', quantum_class: 'quantum_vulnerable', used_by_refs: [], properties: { assetType: 'algorithm' } },
    ] });
    fixture.detectChanges();
    expect(fixture.componentInstance.activeTab).toBe('crypto');
    expect(fixture.nativeElement.textContent).toContain('Crypto inspected: 1 assets');
    expect(fixture.nativeElement.textContent).toContain('Declared cryptography');
    const deps = Array.from(fixture.nativeElement.querySelectorAll('.tabs button') as NodeListOf<HTMLButtonElement>)
      .find(button => button.textContent?.includes('Dependencies'))!;
    deps.click();
    fixture.detectChanges();
    expect(fixture.componentInstance.activeTab).toBe('deps');
    expect(fixture.nativeElement.querySelector('.dep-table-header')).not.toBeNull();
  });

  it('distinguishes inspected empty and uninspected documents', () => {
    for (const inspected of [true, false]) {
      const fixture = TestBed.createComponent(SbomDetailComponent);
      fixture.detectChanges();
      loadSoftware();
      cryptoRequest().flush({ inspected, total: 0, page: 1, page_size: 50, data: [] });
      fixture.detectChanges();
      expect(fixture.componentInstance.activeTab).toBe('vulns');
      expect(fixture.nativeElement.querySelector('.tabs button.active')?.textContent).toContain('Vulnerabilities');
      expect(fixture.nativeElement.querySelector('app-document-crypto')).toBeNull();
      expect(fixture.nativeElement.textContent).toContain(inspected ? 'Cryptography (0)' : 'Vulnerabilities');
      fixture.destroy();
    }
  });

  it('does not replace a user-selected tab when crypto arrives late', () => {
    const fixture = TestBed.createComponent(SbomDetailComponent);
    fixture.detectChanges();
    loadSoftware();
    fixture.detectChanges();
    fixture.componentInstance.selectTab('deps');
    cryptoRequest().flush({ inspected: true, total: 0, page: 1, page_size: 50, data: [] });
    expect(fixture.componentInstance.activeTab).toBe('deps');
  });

  it('retries failed crypto pages and cancels superseded requests', () => {
    const fixture = TestBed.createComponent(SbomDetailComponent);
    fixture.detectChanges();
    loadSoftware();
    cryptoRequest().flush({ inspected: true, total: 100, page: 1, page_size: 50, data: [] });
    fixture.detectChanges();
    fixture.componentInstance.loadCrypto(2);
    cryptoRequest(2).flush('error', { status: 500, statusText: 'Error' });
    fixture.detectChanges();
    expect(fixture.nativeElement.querySelector('[role=alert]')?.textContent).toContain('Could not load');
    fixture.nativeElement.querySelector('[role=alert] button').click();
    const pending = cryptoRequest(2);
    fixture.componentInstance.loadCrypto(1);
    expect(pending.cancelled).toBe(true);
    cryptoRequest().flush({ inspected: true, total: 100, page: 1, page_size: 50, data: [] });
    fixture.componentInstance.loadCrypto(2);
    cryptoRequest(2).flush({ inspected: true, total: 100, page: 2, page_size: 50, data: [] });
    expect(fixture.componentInstance.crypto?.page).toBe(2);
    expect(fixture.componentInstance.cryptoLoading).toBe(false);
  });

  it('retries an initial failure without hiding it as an uninspected document', () => {
    const fixture = TestBed.createComponent(SbomDetailComponent);
    fixture.detectChanges();
    loadSoftware();
    cryptoRequest().flush('error', { status: 500, statusText: 'Error' });
    fixture.detectChanges();
    expect(fixture.nativeElement.textContent).toContain('Could not load');
    fixture.nativeElement.querySelector('[role=alert] button').click();
    cryptoRequest().flush({ inspected: true, total: 0, page: 1, page_size: 50, data: [] });
    fixture.detectChanges();
    expect(fixture.componentInstance.activeTab).toBe('vulns');
  });

  it('should detect copyleft licenses', () => {
    const fixture = TestBed.createComponent(SbomDetailComponent);
    const component = fixture.componentInstance;
    expect(component.isCopyleft('GPL-3.0-only')).toBe(true);
    expect(component.isCopyleft('AGPL-3.0')).toBe(true);
    expect(component.isCopyleft('MIT')).toBe(false);
    expect(component.isCopyleft('Apache-2.0')).toBe(false);
  });

  it('should explain where a dependency license came from', () => {
    const fixture = TestBed.createComponent(SbomDetailComponent);
    const component = fixture.componentInstance as unknown as {
      flattenTree(nodes: unknown[]): { licenseTitle: string }[];
    };
    const flat = component.flattenTree([
      { index: 0, spdx_id: 'a', name: 'a', version: '1', purl: '', license: 'MIT', license_source: 'npm+latest', children: [] },
      { index: 1, spdx_id: 'b', name: 'b', version: '1', purl: '', license: 'NOASSERTION', license_source: 'not-published', children: [] },
      { index: 2, spdx_id: 'c', name: 'c', version: '1', purl: '', license: 'MIT', children: [] },
    ]);
    expect(flat[0].licenseTitle).toContain('Source: npm registry (taken from the latest release');
    expect(flat[1].licenseTitle).toContain('Unknown: Not published');
    expect(flat[2].licenseTitle).toBe('');
  });

  it('should render every package of an expanded license as a non-shrinking row', () => {
    const fixture = TestBed.createComponent(SbomDetailComponent);
    const component = fixture.componentInstance;
    const packages = Array.from({ length: 85 }, (_, i) => `pkg-${i}`);

    component.detail = {
      sbom_id: 'test-sbom-123',
      source_file: 'test.spdx.json',
      document_name: 'test',
    } as any;
    component.licenses = [
      { license_id: 'NOASSERTION', category: 'unknown', package_count: packages.length, packages },
    ];
    component.activeTab = 'licenses';
    component.expandedLicense = 'NOASSERTION';
    fixture.detectChanges();

    const compiled = fixture.nativeElement as HTMLElement;
    const items = compiled.querySelectorAll<HTMLElement>('.lic-pkg-item');
    expect(items.length).toBe(85);

    // The list is a column flex container with max-height + overflow-y: auto.
    // Items must not shrink, otherwise all rows get squashed into the
    // container height instead of scrolling (regression: overlapping rows).
    const style = getComputedStyle(items[0]);
    expect(style.flexShrink).toBe('0');
  });

  it('should render the VEX statements scoped to this SBOM (#350)', () => {
    const fixture = TestBed.createComponent(SbomDetailComponent);
    const component = fixture.componentInstance;

    component.detail = {
      sbom_id: 'test-sbom-123',
      source_file: 'test.spdx.json',
      document_name: 'test',
    } as any;
    component.vexStatements = [
      {
        vex_id: 'v1', document_id: 'd', source_file: 'a.openvex.json',
        sbom_id: 'test-sbom-123', product_purl: 'pkg:golang/x@1',
        vuln_id: 'CVE-2026-1', status: 'not_affected',
        justification: 'vulnerable_code_not_in_execute_path',
        vex_timestamp: '2026-09-01T12:00:00Z', ingested_at: '2026-09-02T12:00:00Z',
        tooling: 'VEXViper/0.1.0',
      },
      {
        vex_id: 'v2', document_id: 'd', source_file: 'b.openvex.json',
        sbom_id: 'test-sbom-123', product_purl: 'pkg:golang/y@2',
        vuln_id: 'CVE-2026-2', status: 'affected',
        justification: '',
        vex_timestamp: '2026-09-01T12:00:00Z', ingested_at: '2026-09-02T12:00:00Z',
      },
    ];
    component.activeTab = 'vex';
    fixture.detectChanges();

    const compiled = fixture.nativeElement as HTMLElement;
    const rows = compiled.querySelectorAll('.vex-row');
    expect(rows.length).toBe(2);

    // Tooling set -> automated badge; no scope badge, every listed
    // statement is scoped to this SBOM (#350).
    expect(rows[0].querySelector('.vex-origin-badge')?.textContent?.trim()).toBe('automated');
    expect(rows[0].querySelector('.vex-scope-badge')).toBeNull();
    expect(rows[1].querySelector('.vex-origin-badge')).toBeNull();
  });

  it('should detect automated statements from role or tooling (#334)', () => {
    const fixture = TestBed.createComponent(SbomDetailComponent);
    const component = fixture.componentInstance;
    expect(component.isAutomated({ tooling: 'VEXViper/0.1.0' } as any)).toBe(true);
    expect(component.isAutomated({ role: 'Automated triage bot' } as any)).toBe(true);
    expect(component.isAutomated({ author: 'Alice' } as any)).toBe(false);
  });
});
