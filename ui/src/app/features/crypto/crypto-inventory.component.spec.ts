import { TestBed } from '@angular/core/testing';
import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { provideRouter } from '@angular/router';
import { CryptoInventoryComponent } from './crypto-inventory.component';

describe('CryptoInventoryComponent', () => {
  it('sizes inventory to the current page rather than the fleet total and caps long pages', async () => {
    await TestBed.configureTestingModule({
      imports: [CryptoInventoryComponent],
      providers: [provideHttpClient(), provideHttpClientTesting(), provideRouter([])],
    }).compileComponents();
    const http = TestBed.inject(HttpTestingController);
    const fixture = TestBed.createComponent(CryptoInventoryComponent);
    fixture.detectChanges();
    http.expectOne(r => r.url === '/api/v1/crypto/libraries').flush({ data: [], total: 0, page: 1, page_size: 50 });
    http.expectOne(r => r.url === '/api/v1/crypto/certificates').flush({ data: [], total: 0, page: 1, page_size: 50 });
    const asset = {
      name: 'RSA-2048', quantum_class: 'quantum_vulnerable', project: 'example',
      version: '1', cluster: '', namespace: '', source_file: 'cbom.json', sbom_id: 'doc', ref: 'rsa',
      suite_indicators: [{ name: 'suite', classes: ['pqc'], unresolved_refs: 1 }],
    };
    for (const [count, height] of [[1, '160px'], [5, '480px']] as const) {
      http.expectOne(r => r.url === '/api/v1/crypto/inventory').flush({
        data: Array.from({ length: count }, () => asset), total: 51, page: 1, page_size: 50,
      });
      http.expectOne(r => r.url === '/api/v1/crypto/coverage').flush({
        documents: 10, inspected: 5, with_assets: 1, without_assets: 4, uninspected: 5,
      });
      fixture.detectChanges();
      await fixture.whenStable();
      fixture.detectChanges();
      expect(fixture.nativeElement.querySelector('[aria-label="Declared cryptographic assets"]').style.height).toBe(height);
      expect(fixture.nativeElement.textContent).toContain('Quantum-vulnerable public-key');
      expect(fixture.nativeElement.textContent).toContain('Suite suite');
      expect(fixture.nativeElement.textContent).toContain('1 unknown or ambiguous references');
      expect(fixture.nativeElement.textContent).not.toContain('quantum_vulnerable');
      expect(fixture.nativeElement.querySelector('.asset').tabIndex).toBe(0);
      fixture.componentInstance.load(1);
    }
    http.expectOne(r => r.url === '/api/v1/crypto/inventory').flush({ data: [], total: 0, page: 1, page_size: 50 });
    http.expectOne(r => r.url === '/api/v1/crypto/coverage').flush({
      documents: 0, inspected: 0, with_assets: 0, without_assets: 0, uninspected: 0,
    });
    fixture.destroy();
    http.verify();
  });

  it('filters declared assets and warns that an empty result is not coverage', async () => {
    await TestBed.configureTestingModule({
      imports: [CryptoInventoryComponent],
      providers: [provideHttpClient(), provideHttpClientTesting(), provideRouter([])],
    }).compileComponents();
    const http = TestBed.inject(HttpTestingController);
    const fixture = TestBed.createComponent(CryptoInventoryComponent);
    fixture.detectChanges();
    http.expectOne(r => r.url === '/api/v1/crypto/libraries').flush({ data: [], total: 0, page: 1, page_size: 50 });
    http.expectOne(r => r.url === '/api/v1/crypto/certificates').flush({ data: [], total: 0, page: 1, page_size: 50 });
    const initial = http.expectOne(r => r.url === '/api/v1/crypto/inventory');
    expect(initial.request.params.has('historical')).toBe(false);
    initial.flush({ data: [], total: 0, page: 1, page_size: 50 });
    http.expectOne(r => r.url === '/api/v1/crypto/coverage').flush({
      documents: 3, inspected: 2, with_assets: 1, without_assets: 1, uninspected: 1,
    });

    fixture.detectChanges();
    await fixture.whenStable();
    fixture.detectChanges();
    expect(fixture.nativeElement.textContent).toContain('Coverage is unknown');
    expect(fixture.nativeElement.textContent).toContain('1 not inspected');
    const select = fixture.nativeElement.querySelector('select') as HTMLSelectElement;
    select.value = 'pqc';
    select.dispatchEvent(new Event('change'));
    const historical = fixture.nativeElement.querySelector('input[name=historical]') as HTMLInputElement;
    historical.checked = true;
    historical.dispatchEvent(new Event('change'));
    const project = fixture.nativeElement.querySelector('input[name=project]') as HTMLInputElement;
    project.value = 'cncf/example';
    project.dispatchEvent(new Event('input'));
    const search = fixture.nativeElement.querySelector('input[name=search]') as HTMLInputElement;
    search.value = 'ML-KEM';
    search.dispatchEvent(new Event('input'));
    for (const [name, value] of [['primitive', 'pke'], ['parameterSet', '768'], ['protocolVersion', '1.3'], ['certIssuer', 'example']]) {
      const input = fixture.nativeElement.querySelector(`input[name=${name}]`) as HTMLInputElement;
      input.value = value;
      input.dispatchEvent(new Event('input'));
    }
    const prioritize = fixture.nativeElement.querySelector('input[name=prioritize]') as HTMLInputElement;
    prioritize.checked = true;
    prioritize.dispatchEvent(new Event('change'));
    const suite = fixture.nativeElement.querySelector('select[name=suiteClass]') as HTMLSelectElement;
    suite.value = 'hybrid';
    suite.dispatchEvent(new Event('change'));
    for (const [name, value] of [['cluster', 'prod'], ['namespace', 'team'], ['tag', 'cncf']]) {
      const input = fixture.nativeElement.querySelector(`input[name=${name}]`) as HTMLInputElement;
      input.value = value;
      input.dispatchEvent(new Event('input'));
    }
    fixture.detectChanges();
    expect(fixture.nativeElement.querySelector('a[download]').getAttribute('href'))
      .toBe('/api/v1/reports/crypto-inventory');
    fixture.componentInstance.load(2);
    fixture.detectChanges();
    const exportUrl = new URL(fixture.nativeElement.querySelector('a[download]').getAttribute('href'), 'http://example');
    expect(exportUrl.searchParams.get('project')).toBe('cncf/example');
    expect(exportUrl.searchParams.get('cluster')).toBe('prod');
    expect(exportUrl.searchParams.get('namespace')).toBe('team');
    expect(exportUrl.searchParams.get('tag')).toBe('cncf');
    expect(exportUrl.searchParams.get('q')).toBe('ML-KEM');
    expect(exportUrl.searchParams.get('parameter_set')).toBe('768');
    expect(exportUrl.searchParams.get('sort')).toBe('references');
    expect(exportUrl.searchParams.get('suite_class')).toBe('hybrid');
    const libraries = http.expectOne(r => r.url === '/api/v1/crypto/libraries');
    expect(libraries.request.params.get('project')).toBe('cncf/example');
    expect(libraries.request.params.get('namespace')).toBe('team');
    libraries.flush({ data: [], total: 0, page: 1, page_size: 50 });
    const certificates = http.expectOne(r => r.url === '/api/v1/crypto/certificates');
    expect(certificates.request.params.get('project')).toBe('cncf/example');
    expect(certificates.request.params.get('historical')).toBe('true');
    expect(certificates.request.params.get('cluster')).toBe('prod');
    expect(certificates.request.params.get('namespace')).toBe('team');
    expect(certificates.request.params.get('tag')).toBe('cncf');
    certificates.flush({ data: [], total: 0, page: 1, page_size: 50 });
    const filtered = http.expectOne(r => r.url === '/api/v1/crypto/inventory');
    expect(filtered.request.params.get('class')).toBe('pqc');
    expect(filtered.request.params.get('historical')).toBe('true');
    expect(filtered.request.params.get('page')).toBe('2');
    expect(filtered.request.params.get('project')).toBe('cncf/example');
    expect(filtered.request.params.get('namespace')).toBe('team');
    expect(filtered.request.params.get('q')).toBe('ML-KEM');
    expect(filtered.request.params.get('primitive')).toBe('pke');
    expect(filtered.request.params.get('parameter_set')).toBe('768');
    expect(filtered.request.params.get('protocol_version')).toBe('1.3');
    expect(filtered.request.params.get('cert_issuer')).toBe('example');
    expect(filtered.request.params.get('sort')).toBe('references');
    expect(filtered.request.params.get('suite_class')).toBe('hybrid');
    filtered.flush({ data: [], total: 0, page: 2, page_size: 50 });
    const coverage = http.expectOne(r => r.url === '/api/v1/crypto/coverage');
    expect(coverage.request.params.get('historical')).toBe('true');
    expect(coverage.request.params.get('project')).toBe('cncf/example');
    expect(coverage.request.params.get('namespace')).toBe('team');
    expect(coverage.request.params.has('q')).toBe(false);
    coverage.flush({ documents: 3, inspected: 2, with_assets: 1, without_assets: 1, uninspected: 1 });
    fixture.detectChanges();
    fixture.componentInstance.load(1);
    http.expectOne(r => r.url === '/api/v1/crypto/coverage').flush({ documents: 0, inspected: 0, with_assets: 0, without_assets: 0, uninspected: 0 });
    http.expectOne(r => r.url === '/api/v1/crypto/inventory').flush('failure', { status: 500, statusText: 'error' });
    fixture.detectChanges();
    expect(fixture.nativeElement.querySelector('[role=alert]').textContent).toContain('Could not load');
    fixture.destroy();
    http.verify();
  });

  it('shows missing-policy state without implying approval', async () => {
    await TestBed.configureTestingModule({
      imports: [CryptoInventoryComponent],
      providers: [provideHttpClient(), provideHttpClientTesting(), provideRouter([])],
    }).compileComponents();
    const http = TestBed.inject(HttpTestingController);
    const fixture = TestBed.createComponent(CryptoInventoryComponent);
    fixture.detectChanges();
    http.expectOne(r => r.url === '/api/v1/crypto/libraries').flush({ data: [], total: 0, page: 1, page_size: 50 });
    http.expectOne(r => r.url === '/api/v1/crypto/certificates').flush({ data: [], total: 0, page: 1, page_size: 50 });
    http.expectOne(r => r.url === '/api/v1/crypto/inventory').flush({ data: [], total: 0, page: 1, page_size: 50 });
    http.expectOne(r => r.url === '/api/v1/crypto/coverage').flush({ documents: 1, inspected: 1, with_assets: 1, without_assets: 0, uninspected: 0 });
    fixture.componentInstance.policyView = true;
    fixture.componentInstance.load(1);
    http.expectOne(r => r.url === '/api/v1/crypto/policy').flush({
      data: [], total: 0, page: 1, page_size: 50, policy_present: false,
    });
    http.expectOne(r => r.url === '/api/v1/crypto/coverage').flush({ documents: 1, inspected: 1, with_assets: 1, without_assets: 0, uninspected: 0 });
    fixture.detectChanges();
    expect(fixture.nativeElement.textContent).toContain('No crypto policy is configured');
    expect(fixture.nativeElement.querySelectorAll('a[download]')[2].getAttribute('href')).toBe('/api/v1/reports/crypto-policy');
    fixture.destroy();
    http.verify();
  });

  it('requests migration priorities across all pages by declared reference count', async () => {
    await TestBed.configureTestingModule({
      imports: [CryptoInventoryComponent],
      providers: [provideHttpClient(), provideHttpClientTesting(), provideRouter([])],
    }).compileComponents();
    const http = TestBed.inject(HttpTestingController);
    const fixture = TestBed.createComponent(CryptoInventoryComponent);
    fixture.detectChanges();
    http.expectOne(r => r.url === '/api/v1/crypto/libraries').flush({ data: [], total: 0, page: 1, page_size: 50 });
    http.expectOne(r => r.url === '/api/v1/crypto/certificates').flush({ data: [], total: 0, page: 1, page_size: 50 });
    http.expectOne(r => r.url === '/api/v1/crypto/inventory').flush({ data: [], total: 0, page: 1, page_size: 50 });
    http.expectOne(r => r.url === '/api/v1/crypto/coverage').flush({ documents: 0, inspected: 0, with_assets: 0, without_assets: 0, uninspected: 0 });
    fixture.componentInstance.showMigrationPriorities();
    const request = http.expectOne(r => r.url === '/api/v1/crypto/inventory');
    expect(request.request.params.get('class')).toBe('quantum_vulnerable');
    expect(request.request.params.get('sort')).toBe('references');
    request.flush({ data: [], total: 0, page: 1, page_size: 50 });
    http.expectOne(r => r.url === '/api/v1/crypto/coverage').flush({ documents: 0, inspected: 0, with_assets: 0, without_assets: 0, uninspected: 0 });
    fixture.detectChanges();
    expect(fixture.nativeElement.textContent).toContain('not a deployment count');
    fixture.destroy();
    http.verify();
  });
});
