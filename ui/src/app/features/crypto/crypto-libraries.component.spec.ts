import { TestBed } from '@angular/core/testing';
import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { CryptoLibrariesComponent } from './crypto-libraries.component';

describe('CryptoLibrariesComponent', () => {
  it('scopes library declarations to the selected project and version', async () => {
    await TestBed.configureTestingModule({
      imports: [CryptoLibrariesComponent],
      providers: [provideHttpClient(), provideHttpClientTesting()],
    }).compileComponents();
    const http = TestBed.inject(HttpTestingController);
    const fixture = TestBed.createComponent(CryptoLibrariesComponent);
    fixture.componentRef.setInput('project', 'example');
    fixture.componentRef.setInput('version', '2');
    fixture.detectChanges();
    const request = http.expectOne(r => r.url === '/api/v1/crypto/libraries');
    expect(request.request.params.get('project')).toBe('example');
    expect(request.request.params.get('version')).toBe('2');
    request.flush({ data: [], total: 0, page: 1, page_size: 50 });
    fixture.detectChanges();
    expect(fixture.nativeElement.textContent).toContain('does not prove build configuration, runtime use');
    expect(fixture.nativeElement.textContent).toContain('No catalogued libraries found');
    expect(fixture.nativeElement.querySelector('cdk-virtual-scroll-viewport')).toBeNull();
    fixture.componentRef.setInput('version', '1');
    fixture.detectChanges();
    const old = http.expectOne(r => r.url === '/api/v1/crypto/libraries');
    expect(old.request.params.get('version')).toBe('1');
    old.flush('failure', { status: 500, statusText: 'error' });
    fixture.detectChanges();
    expect(fixture.nativeElement.querySelector('[role=alert]').textContent).toContain('Could not load');
    fixture.destroy();
    http.verify();
  });

  it('displays sourced capability without claiming runtime use and pages results', async () => {
    await TestBed.configureTestingModule({
      imports: [CryptoLibrariesComponent],
      providers: [provideHttpClient(), provideHttpClientTesting()],
    }).compileComponents();
    const http = TestBed.inject(HttpTestingController);
    const fixture = TestBed.createComponent(CryptoLibrariesComponent);
    fixture.detectChanges();
    http.expectOne(r => r.url === '/api/v1/crypto/libraries').flush({
      data: [{
        project: 'example', version: '2', sbom_id: 'doc', source_file: 'bom.json',
        cluster: 'prod', namespace: 'ns', package_name: 'openssl', package_version: '3.5.0',
        purl: 'pkg:conan/openssl@3.5.0', open_vulnerabilities: 1, project_count: 2, match: 'pkg:conan/openssl',
        name: 'OpenSSL', provides: ['ML-KEM'], pqc_from: '3.5.0',
        pqc_source: 'https://example.test/openssl', pqc_capability: 'catalogued_capability',
      }], total: 51, page: 1, page_size: 50,
    });
    fixture.detectChanges();
    await fixture.whenStable();
    fixture.detectChanges();
    expect(fixture.nativeElement.textContent).toContain('does not prove build configuration');
    expect(fixture.nativeElement.querySelector('[aria-label="Cryptographic libraries"]').style.height).toBe('180px');
    expect(fixture.nativeElement.textContent).toContain('Catalogued capability');
    expect(fixture.nativeElement.textContent).not.toContain('catalogued_capability');
    expect(fixture.componentInstance.result?.data[0].pqc_source).toBe('https://example.test/openssl');
    expect(fixture.componentInstance.result?.data[0].open_vulnerabilities).toBe(1);
    fixture.nativeElement.querySelectorAll('button')[3].click();
    const next = http.expectOne(r => r.url === '/api/v1/crypto/libraries');
    expect(next.request.params.get('page')).toBe('2');
    next.flush({ data: [], total: 51, page: 2, page_size: 50 });
    fixture.componentInstance.cluster = 'prod';
    fixture.componentInstance.tag = 'cncf';
    fixture.componentInstance.load(1);
    const filtered = http.expectOne(r => r.url === '/api/v1/crypto/libraries');
    expect(filtered.request.params.get('cluster')).toBe('prod');
    expect(filtered.request.params.get('tag')).toBe('cncf');
    filtered.flush({ data: [], total: 0, page: 1, page_size: 50 });
    fixture.destroy();
    http.verify();
  });

  it('shows grouped versions with scoped counts and cancels stale summaries', async () => {
    await TestBed.configureTestingModule({
      imports: [CryptoLibrariesComponent],
      providers: [provideHttpClient(), provideHttpClientTesting()],
    }).compileComponents();
    const http = TestBed.inject(HttpTestingController);
    const fixture = TestBed.createComponent(CryptoLibrariesComponent);
    fixture.componentRef.setInput('project', 'example');
    fixture.componentRef.setInput('version', '2');
    fixture.componentRef.setInput('cluster', 'prod');
    fixture.detectChanges();
    http.expectOne(r => r.url === '/api/v1/crypto/libraries').flush({ data: [], total: 0, page: 1, page_size: 50 });
    fixture.componentInstance.startSummary();
    const request = http.expectOne(r => r.url === '/api/v1/crypto/libraries/summary');
    expect(request.request.params.get('project')).toBe('example');
    expect(request.request.params.get('version')).toBe('2');
    expect(request.request.params.get('cluster')).toBe('prod');
    request.flush({ data: [{ match: 'pkg:conan/openssl', name: 'OpenSSL', package_version: '3.5.0',
      project_count: 2, document_count: 3, open_vulnerabilities: 1, pqc_capability: 'unknown',
      reason: 'multiple PURLs in group; inspect individual declarations' }], total: 51, page: 1, page_size: 50 });
    fixture.detectChanges();
    expect(fixture.componentInstance.summary?.data[0].project_count).toBe(2);
    expect(fixture.nativeElement.querySelector('[aria-label="Grouped cryptographic libraries"]').style.height).toBe('180px');
    expect(fixture.nativeElement.textContent).toContain('not unique vulnerabilities across the fleet');
    fixture.componentInstance.cluster = 'unapplied';
    fixture.componentInstance.loadSummary(2);
    const pending = http.expectOne(r => r.url === '/api/v1/crypto/libraries/summary' && r.params.get('page') === '2');
    expect(pending.request.params.get('cluster')).toBe('prod');
    fixture.componentRef.setInput('version', '1');
    fixture.detectChanges();
    expect(pending.cancelled).toBe(true);
    expect(fixture.componentInstance.summary).toBeNull();
    http.expectOne(r => r.url === '/api/v1/crypto/libraries').flush({ data: [], total: 0, page: 1, page_size: 50 });
    fixture.destroy();
    http.verify();
  });
});
