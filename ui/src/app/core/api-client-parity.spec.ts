import { TestBed } from '@angular/core/testing';
import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { describe, it, expect, beforeEach } from 'vitest';
import { ApiService } from './api.service';
import { BomhortApiClient } from '@bomhort/api-client';

// The fetch client is the published contract; the Angular service is one
// consumer. This test proves every method issues the identical request so
// a component ported to another framework hits the same endpoints.
const calls: Record<string, unknown[]> = {
  getDashboardStats: [{ cluster: 'prod-eu', namespace: '' }],
  getQualityStats: [],
  getEpssStatus: [],
  getSboms: [{ page: 2, pageSize: 25, search: 'gin', project: 'payment-api', minQuality: 70, extraField: { extra_field: 'owner_contact', extra_value: 'team@example.com' } }],
  getSbomDetail: ['id-1'],
  getSbomDependencies: ['id-1'],
  getSbomVulnerabilities: ['id-1', 'direct'],
  getSbomVex: ['id-1'],
  getSbomLicenses: ['id-1'],
  getVulnerabilities: [3, 10, 'transitive', { cluster: 'prod-eu,prod-us', tag: 'sandbox' }],
  getAffectedProjectsByCVE: ['CVE-2024-1', { namespace: 'payments' }],
  getLicenseCompliance: ['GPL-3.0-only'],
  getLicenseSources: [],
  getLicenseDiscrepancies: [{ sbom_id: 'id-1' }],
  getProjectsWithLicenseViolations: [],
  getProjectLicenseViolationSummaries: ['pay'],
  getDependencyStats: [0], // 0 is a real value and must not be dropped like '' / undefined
  getVersionSkew: [1, 20, 'lodash'],
  getVEXStatements: [1, 50],
  getLicenseExceptions: [],
  getPrivateVulnerabilities: [],
  getRemediationPolicy: [],
  getArchivedPackages: ['id-1'],
  getArchivedRepos: [2, 20],
  searchPackages: ['net', 2, 10],
  getPackageDetail: ['golang.org/x/net', 1, 50],
  getProjects: [1, 50, '', 'sandbox'],
  getProjectGroups: [1, 50, 'api', ''],
  getTags: [],
  getOrigins: [],
  getProjectDetail: ['org/project'],
  getProjectCrypto: ['org/project', '1.0', 2],
  getProjectCryptoHistory: ['org/project', 2],
  getDocumentCrypto: ['id-1', 2],
  getCryptoInventory: ['pqc', true, 2, 'org/project', { cluster: 'prod', namespace: 'ns', tag: 'cncf', q: 'ML-KEM', suite_class: 'pqc' }],
  getCryptoPolicy: ['pqc', true, 2, 'org/project', { cluster: 'prod', namespace: 'ns', tag: 'cncf', q: 'ML-KEM', version: '2', suite_class: 'hybrid' }],
  getCryptoLibraries: ['org/project', '1.0', true, 2, 'prod', 'cncf', 'ns'],
  getCryptoLibrarySummary: ['org/project', '1.0', true, 2, 'prod', 'cncf', 'ns'],
  getCryptoCoverage: [true, { project: 'org/project', cluster: 'prod', namespace: 'ns', tag: 'cncf' }],
  getCryptoSummary: [{ project: 'org/project', version: '2', cluster: 'prod', namespace: 'ns', tag: 'cncf', historical: true }],
  getCryptoAgility: [{ project: 'org/project', version: '2', cluster: 'prod', namespace: 'ns', tag: 'cncf', historical: true }],
  getCryptoCertificates: ['org/project', true, 30, 2, { cluster: 'prod', namespace: 'ns', tag: 'cncf' }],
  getProjectSboms: ['org/project', 1, 50],
  getProjectVulnerabilities: ['org/project', 'root'],
  getProjectPackages: ['org/project', 1, 50, 'x'],
  globalSearch: ['go', 5],
  getFleet: [],
  getClusters: [],
  getClusterStats: ['prod-eu'],
  getClusterSboms: ['prod-eu', 1, 50],
  getNamespaces: ['prod-eu'],
  getNamespaceStats: ['payments', 'prod-eu'],
  getNamespaceSboms: ['payments', 'prod-eu', 2, 50],
  uploadEvidence: ['id-1', '{"config":{}}', 'ref-1'],
  getImage: ['sha256:abc'],
  getKevStatus: [],
};

// The fetch client's getSboms keeps its AbortSignal in sixth position; the
// extra-field filter is passed through the options form in both clients.
describe('ApiService ↔ @bomhort/api-client parity', () => {
  let service: ApiService;
  let http: HttpTestingController;

  beforeEach(() => {
    TestBed.configureTestingModule({ providers: [provideHttpClient(), provideHttpClientTesting()] });
    service = TestBed.inject(ApiService);
    http = TestBed.inject(HttpTestingController);
  });

  for (const [method, args] of Object.entries(calls)) {
    it(`${method} requests the same URL`, async () => {
      let fetched = '';
      const client = new BomhortApiClient({
        fetch: async (input) => {
          fetched = String(input);
          return new Response('{}', { status: 200, headers: { 'Content-Type': 'application/json' } });
        },
      });
      const svc = service as unknown as Record<string, (...a: unknown[]) => { subscribe(): void }>;
      const cli = client as unknown as Record<string, (...a: unknown[]) => Promise<unknown>>;

      svc[method](...args).subscribe();
      const req = http.expectOne(() => true);
      req.flush({});
      await cli[method](...args);

      // Same path and same decoded params; HttpParams leaves "/" unencoded and
      // orders keys differently, both irrelevant to the server.
      const a = new URL(fetched, 'http://h');
      const b = new URL(req.request.urlWithParams, 'http://h');
      expect(a.pathname).toBe(b.pathname);
      expect([...a.searchParams.entries()].sort()).toEqual([...b.searchParams.entries()].sort());
      http.verify();
    });
  }

  it('getSboms keeps its AbortSignal in sixth position', async () => {
    let seen: AbortSignal | null | undefined;
    let fetched = '';
    const client = new BomhortApiClient({
      fetch: async (input, init) => {
        fetched = String(input);
        seen = init?.signal;
        return new Response('{}', { status: 200, headers: { 'Content-Type': 'application/json' } });
      },
    });
    const ctl = new AbortController();
    await client.getSboms(1, 50, '', '', 0, ctl.signal);
    expect(seen).toBe(ctl.signal);
    expect(new URL(fetched, 'http://h').searchParams.has('extra_field')).toBe(false);
  });

  it('combines origin, image and extra-field filters in both clients', async () => {
    let fetched = '';
    let seen: AbortSignal | null | undefined;
    const client = new BomhortApiClient({
      fetch: async (input, init) => {
        fetched = String(input);
        seen = init?.signal;
        return new Response('{}', { status: 200, headers: { 'Content-Type': 'application/json' } });
      },
    });
    const field = { extra_field: 'owner_contact', extra_value: 'team@example.com' };
    const ctl = new AbortController();
    const options = { page: 2, pageSize: 25, search: 'gin', project: 'payment-api', origin: 'ci', minQuality: 70, digest: 'sha256:abc', extraField: field };
    service.getSboms(options).subscribe();
    const req = http.expectOne((r) => r.url.endsWith('/sboms'));
    await client.getSboms({ ...options, signal: ctl.signal });

    const params = new URL(fetched, 'http://h').searchParams;
    expect([...params.entries()].sort()).toEqual([...req.request.params.keys()]
      .map((key) => [key, req.request.params.get(key)!]).sort());
    expect(params.get('origin')).toBe('ci');
    expect(params.get('digest')).toBe('sha256:abc');
    expect(params.get('extra_field')).toBe('owner_contact');
    expect(params.get('extra_value')).toBe('team@example.com');
    expect(seen).toBe(ctl.signal);
    req.flush({});

    await client.getSboms({ page: 2, pageSize: 25, search: 'gin', project: 'payment-api', minQuality: 70, extraField: field, signal: ctl.signal });
    expect(new URL(fetched, 'http://h').searchParams.get('extra_field')).toBe('owner_contact');
    expect(seen).toBe(ctl.signal);
    http.verify();
  });

  it('download and report URLs match', () => {
    const client = new BomhortApiClient();
    expect(client.getSbomDownloadUrl('abc')).toBe(service.getSbomDownloadUrl('abc'));
    expect(client.vulnerabilityReportUrl('direct')).toBe(service.vulnerabilityReportUrl('direct'));
    expect(client.vulnerabilityReportUrl()).toBe(service.vulnerabilityReportUrl());
    expect(client.getSbomNoticesUrl('abc')).toBe(service.getSbomNoticesUrl('abc'));
    expect(client.getProjectNoticesUrl('prj', 'v1')).toBe(service.getProjectNoticesUrl('prj', 'v1'));
    expect(client.getProjectNoticesUrl('prj')).toBe(service.getProjectNoticesUrl('prj'));
    expect(client.cryptoInventoryReportUrl('pqc', true)).toBe(service.cryptoInventoryReportUrl('pqc', true));
    expect(client.cryptoInventoryReportUrl('', false)).toBe(service.cryptoInventoryReportUrl('', false));
    expect(client.cryptoPolicyReportUrl('pqc', true)).toBe(service.cryptoPolicyReportUrl('pqc', true));
    expect(client.cryptoPolicyReportUrl('', false)).toBe(service.cryptoPolicyReportUrl('', false));
    expect(client.cryptoMigrationReportUrl('pqc', true)).toBe(service.cryptoMigrationReportUrl('pqc', true));
    for (const [actual, expected] of [
      [client.cryptoInventoryReportUrl('pqc', true, 'org/project'), service.cryptoInventoryReportUrl('pqc', true, 'org/project')],
      [client.cryptoPolicyReportUrl('pqc', true, 'org/project'), service.cryptoPolicyReportUrl('pqc', true, 'org/project')],
      [client.cryptoMigrationReportUrl('pqc', true, 'org/project'), service.cryptoMigrationReportUrl('pqc', true, 'org/project')],
    ]) {
      const a = new URL(actual, 'http://h');
      const b = new URL(expected, 'http://h');
      expect(a.pathname).toBe(b.pathname);
      expect([...a.searchParams.entries()]).toEqual([...b.searchParams.entries()]);
    }
  });

  it('every ApiService method has a counterpart', () => {
    const own = Object.getOwnPropertyNames(ApiService.prototype).filter((n) => n !== 'constructor');
    const covered = new Set([...Object.keys(calls), 'getSbomDownloadUrl', 'vulnerabilityReportUrl', 'getSbomNoticesUrl', 'getProjectNoticesUrl', 'cryptoInventoryReportUrl', 'cryptoPolicyReportUrl', 'cryptoMigrationReportUrl']);
    expect(own.filter((n) => !covered.has(n))).toEqual([]);
    for (const n of own) expect(typeof (BomhortApiClient.prototype as never)[n]).toBe('function');
  });

  it('throws ApiError with status and body on non-2xx', async () => {
    const client = new BomhortApiClient({
      baseUrl: 'https://x/api/v1/',
      apiKey: 'k',
      fetch: async (_i, init) => {
        expect((init?.headers as Record<string, string>)['X-API-Key']).toBe('k');
        return new Response('nope', { status: 404 });
      },
    });
    await expect(client.getTags()).rejects.toMatchObject({ name: 'ApiError', status: 404, body: 'nope', url: 'https://x/api/v1/tags' });
  });

  it('preserves trailing AbortSignal backward compatibility across shifted methods', async () => {
    let capturedSignal: AbortSignal | undefined;
    let capturedUrl = '';
    const client = new BomhortApiClient({
      fetch: async (input, init) => {
        capturedUrl = String(input);
        capturedSignal = init?.signal ?? undefined;
        return new Response('{}', { status: 200, headers: { 'Content-Type': 'application/json' } });
      },
    });

    const controller = new AbortController();

    await client.getCryptoInventory('', false, 1, controller.signal);
    expect(capturedUrl).toBe('/api/v1/crypto/inventory?page=1&page_size=50');
    expect(capturedSignal).toBe(controller.signal);
    await client.getCryptoPolicy('', false, 1, 'org/project', controller.signal);
    expect(new URL(capturedUrl, 'http://h').searchParams.get('project')).toBe('org/project');
    expect(capturedSignal).toBe(controller.signal);

    // 1. getFleet(controller.signal)
    await client.getFleet(controller.signal);
    expect(capturedUrl).toBe('/api/v1/fleet');
    expect(capturedSignal).toBe(controller.signal);

    await client.getFleet('ci', controller.signal);
    expect(capturedUrl).toBe('/api/v1/fleet?origin=ci');
    expect(capturedSignal).toBe(controller.signal);

    // 2. getSboms(..., controller.signal)
    await client.getSboms(1, 50, '', '', controller.signal);
    expect(capturedUrl).toBe('/api/v1/sboms?page=1&page_size=50');
    expect(capturedSignal).toBe(controller.signal);

    await client.getSboms(1, 50, '', '', 'ci', controller.signal);
    expect(capturedUrl).toBe('/api/v1/sboms?page=1&page_size=50&origin=ci');
    expect(capturedSignal).toBe(controller.signal);

    // 3. getVulnerabilities(..., controller.signal)
    await client.getVulnerabilities(1, 50, '', controller.signal);
    expect(capturedUrl).toBe('/api/v1/vulnerabilities?page=1&page_size=50');
    expect(capturedSignal).toBe(controller.signal);

    await client.getVulnerabilities(1, 50, '', 'ci', controller.signal);
    expect(capturedUrl).toBe('/api/v1/vulnerabilities?page=1&page_size=50&origin=ci');
    expect(capturedSignal).toBe(controller.signal);

    // 4. getProjects(..., controller.signal)
    await client.getProjects(1, 50, '', '', controller.signal);
    expect(capturedUrl).toBe('/api/v1/projects?page=1&page_size=50');
    expect(capturedSignal).toBe(controller.signal);

    await client.getProjects(1, 50, '', '', 'ci', controller.signal);
    expect(capturedUrl).toBe('/api/v1/projects?page=1&page_size=50&origin=ci');
    expect(capturedSignal).toBe(controller.signal);

    // 5. getProjectGroups(..., controller.signal)
    await client.getProjectGroups(1, 50, '', '', controller.signal);
    expect(capturedUrl).toBe('/api/v1/projects?group_by=parent&page=1&page_size=50');
    expect(capturedSignal).toBe(controller.signal);

    await client.getProjectGroups(1, 50, '', '', 'ci', controller.signal);
    expect(capturedUrl).toBe('/api/v1/projects?group_by=parent&page=1&page_size=50&origin=ci');
    expect(capturedSignal).toBe(controller.signal);

    // 6. getClusterSboms(..., controller.signal)
    await client.getClusterSboms('prod-eu', 1, 50, controller.signal);
    expect(capturedUrl).toBe('/api/v1/clusters/prod-eu/sboms?page=1&page_size=50');
    expect(capturedSignal).toBe(controller.signal);

    await client.getClusterSboms('prod-eu', 1, 50, 'ci', controller.signal);
    expect(capturedUrl).toBe('/api/v1/clusters/prod-eu/sboms?page=1&page_size=50&origin=ci');
    expect(capturedSignal).toBe(controller.signal);

    // 7. getNamespaceSboms(..., controller.signal)
    await client.getNamespaceSboms('payments', 'prod-eu', 1, 50, controller.signal);
    expect(capturedUrl).toBe('/api/v1/namespaces/payments/sboms?cluster=prod-eu&page=1&page_size=50');
    expect(capturedSignal).toBe(controller.signal);

    await client.getNamespaceSboms('payments', 'prod-eu', 1, 50, 'ci', controller.signal);
    expect(capturedUrl).toBe('/api/v1/namespaces/payments/sboms?cluster=prod-eu&page=1&page_size=50&origin=ci');
    expect(capturedSignal).toBe(controller.signal);
  });

  it('getSboms preserves AbortSignal position for legacy callers', async () => {
    let capturedSignal: AbortSignal | undefined;
    let capturedUrl = '';
    const controller = new AbortController();
    const client = new BomhortApiClient({
      fetch: async (input, init) => {
        capturedUrl = String(input);
        capturedSignal = init?.signal ?? undefined;
        return new Response(JSON.stringify({ items: [], total: 0, page: 1, page_size: 50 }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      },
    });

    // Legacy call: (page, pageSize, search, project, minQuality, signal)
    await client.getSboms(1, 50, '', '', 0, controller.signal);
    expect(capturedSignal).toBe(controller.signal);
    expect(capturedUrl).not.toContain('digest=');

    // New call with digest: (page, pageSize, search, project, origin, minQuality, digest, signal)
    const controller2 = new AbortController();
    await client.getSboms(1, 50, '', '', '', 0, 'sha256:xyz', controller2.signal);
    expect(capturedSignal).toBe(controller2.signal);
    expect(capturedUrl).toContain('digest=sha256%3Axyz');
  });

  it('checkImage returns true on 200, false on 404, and throws ApiError on 401/500', async () => {
    let mockStatus = 200;
    const client = new BomhortApiClient({
      fetch: async () => new Response('auth or server error', { status: mockStatus }),
    });

    mockStatus = 200;
    expect(await client.checkImage('sha256:abc')).toBe(true);

    mockStatus = 404;
    expect(await client.checkImage('sha256:abc')).toBe(false);

    mockStatus = 401;
    await expect(client.checkImage('sha256:abc')).rejects.toMatchObject({
      name: 'ApiError',
      status: 401,
      body: 'auth or server error',
    });

    mockStatus = 500;
    await expect(client.checkImage('sha256:abc')).rejects.toMatchObject({
      name: 'ApiError',
      status: 500,
      body: 'auth or server error',
    });
  });

  it('getImage supports pagination across multiple pages', async () => {
    const requestedUrls: string[] = [];
    const client = new BomhortApiClient({
      fetch: async (input) => {
        requestedUrls.push(String(input));
        const url = new URL(String(input), 'http://localhost');
        const page = url.searchParams.get('page');
        if (page === '2') {
          return new Response(
            JSON.stringify({
              digest: 'sha256:abc',
              total: 51,
              page: 2,
              page_size: 50,
              sboms: [{ sbom_id: '51', source_file: 'b.json', document_name: 'b', ingested_at: '2026-01-01T00:00:00Z' }],
            }),
            { status: 200, headers: { 'Content-Type': 'application/json' } },
          );
        }
        return new Response(
          JSON.stringify({
            digest: 'sha256:abc',
            total: 51,
            page: 1,
            page_size: 50,
            sboms: Array.from({ length: 50 }, (_, i) => ({
              sbom_id: String(i + 1),
              source_file: `${i + 1}.json`,
              document_name: `doc-${i + 1}`,
              ingested_at: '2026-01-01T00:00:00Z',
            })),
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      },
    });

    const page1 = await client.getImage('sha256:abc');
    expect(page1.total).toBe(51);
    expect(page1.page).toBe(1);
    expect(page1.sboms.length).toBe(50);
    expect(requestedUrls[0]).toContain('/images/sha256%3Aabc?page=1&page_size=50');

    const page2 = await client.getImage('sha256:abc', 2, 50);
    expect(page2.total).toBe(51);
    expect(page2.page).toBe(2);
    expect(page2.sboms.length).toBe(1);
    expect(page2.sboms[0].sbom_id).toBe('51');
    expect(requestedUrls[1]).toContain('/images/sha256%3Aabc?page=2&page_size=50');
  });
});
