import { TestBed } from '@angular/core/testing';
import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { CryptoPanelComponent } from './crypto-panel.component';

describe('CryptoPanelComponent', () => {
  it('distinguishes uninspected documents from declared crypto assets', async () => {
    await TestBed.configureTestingModule({
      imports: [CryptoPanelComponent],
      providers: [provideHttpClient(), provideHttpClientTesting()],
    }).compileComponents();
    const http = TestBed.inject(HttpTestingController);
    const fixture = TestBed.createComponent(CryptoPanelComponent);
    fixture.componentRef.setInput('name', 'cncf/example');
    fixture.detectChanges();
    http.expectOne(r => r.url === '/api/v1/projects/cncf%2Fexample/crypto').flush({
      project: 'cncf/example', version: '2', total: 1, page: 1, page_size: 50,
      data: [{ sbom_id: 'doc', source_file: 'cbom.json', version: '2', cluster: '', namespace: '', inspected: false, asset_count: 0 }],
    });
    const summary = http.expectOne(r => r.url === '/api/v1/crypto/summary');
    expect(summary.request.params.get('project')).toBe('cncf/example');
    expect(summary.request.params.get('version')).toBe('2');
    summary.flush({ total: 3, quantum_vulnerable: 1, quantum_reduced: 1, pqc: 1, hybrid: 0, unknown: 0 });
    const policy = http.expectOne(r => r.url === '/api/v1/crypto/policy');
    expect(policy.request.params.get('project')).toBe('cncf/example');
    expect(policy.request.params.get('version')).toBe('2');
    policy.flush({ data: [], total: 0, page: 1, page_size: 50, policy_present: false });
    fixture.detectChanges();
    const documentButton = fixture.nativeElement.querySelector('.document-button') as HTMLButtonElement;
    expect(documentButton.getAttribute('aria-pressed')).toBe('false');
    const libraries = http.expectOne(r => r.url === '/api/v1/crypto/libraries');
    expect(libraries.request.params.get('project')).toBe('cncf/example');
    expect(libraries.request.params.get('version')).toBe('2');
    libraries.flush({ data: [], total: 0, page: 1, page_size: 50 });
    expect(fixture.nativeElement.textContent).toContain('not inspected');
    expect(fixture.nativeElement.textContent).toContain('1 quantum-vulnerable public-key');
    expect(fixture.nativeElement.textContent).toContain('No crypto policy is configured');
    fixture.componentInstance.loadHistory(1);
    const history = http.expectOne(r => r.url === '/api/v1/projects/cncf%2Fexample/crypto/history');
    history.flush({ total: 1, page: 1, page_size: 50, data: [{
      version: '1', cluster: 'prod', namespace: 'team', documents: 2, inspected: 1, with_assets: 1,
      assets: 1, quantum_vulnerable: 1, quantum_reduced: 0, pqc: 0, hybrid: 0, unknown: 0,
    }] });
    fixture.detectChanges();
    expect(fixture.nativeElement.textContent).toContain('1 of 2 documents inspected');
    expect(fixture.nativeElement.textContent).toContain('Remaining documents have unknown coverage');
    documentButton.click();
    http.expectOne(r => r.url === '/api/v1/sboms/doc/crypto').flush({
      inspected: true, total: 5, page: 1, page_size: 50,
      source: {
        timestamp: '2026-12-09T12:00:00Z',
        tools: ['tls-scanner'],
        description: 'Recorded endpoint properties',
      },
      endpoints_truncated: false,
      endpoints: [{
        ref: 'endpoint-1', name: 'api.example.test',
        default_probe: {
          group: 'X25519', group_class: 'quantum_vulnerable',
          signature: 'rsa_pss_rsae_sha256', signature_class: 'quantum_vulnerable', cipher_suite: 'TLS_AES_128_GCM_SHA256',
        },
        tls12_probe: {
          group: 'secp256r1', group_class: 'quantum_reduced',
          signature: 'rsa_pkcs1_sha256', signature_class: 'quantum_vulnerable', cipher_suite: 'TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256',
        },
        tls13_accepted_groups: ['X25519', 'secp256r1'], tls12_accepted_groups: ['secp256r1'],
        ambiguous_properties: ['tls.cipherSuite'], ambiguous_ref: false,
        dependency_refs: ['lib-ref'], dependency_refs_truncated: false,
      }],
      data: [
        { name: 'RSA-2048', ref: 'rsa', quantum_class: 'quantum_vulnerable', used_by_refs: ['lib'], used_by_components: [{ ref: 'lib', name: 'example library' }], used_by_truncated: true, properties: { assetType: 'algorithm' } },
        { name: 'TLS', ref: 'tls', quantum_class: 'unknown', used_by_refs: [], properties: { assetType: 'protocol' } },
        { name: 'cert', ref: 'cert', quantum_class: 'unknown', used_by_refs: [], properties: { assetType: 'certificate' },
          certificate_evidence: { serial_number: 'AB', schema_serial_number: 'CD', schema_fingerprint: { alg: 'SHA-256', content: 'ab'.repeat(32) } } },
        { name: 'key', ref: 'key', quantum_class: 'unknown', used_by_refs: [], properties: { assetType: 'related-crypto-material' } },
        { name: 'other', ref: '', quantum_class: 'unknown', used_by_refs: [], properties: { assetType: '' } },
      ],
    });
    fixture.detectChanges();
    expect(fixture.componentInstance.document?.data[0].quantum_class).toBe('quantum_vulnerable');
    expect(fixture.componentInstance.groups.map(group => [group.label, group.assets.length])).toEqual([
      ['Algorithms', 1], ['Protocols', 1], ['Certificates', 1], ['Key material', 1], ['Unknown or other assets', 1],
    ]);
    expect(fixture.componentInstance.groups[0].assets[0].used_by_components?.[0].name).toBe('example library');
    await fixture.whenStable();
    fixture.detectChanges();
    expect(fixture.nativeElement.textContent).toContain('Reference list truncated at the safety limit');
    expect(fixture.nativeElement.querySelector('.document-button').getAttribute('aria-pressed')).toBe('true');
    const viewports = fixture.nativeElement.querySelectorAll('cdk-virtual-scroll-viewport');
    expect(fixture.nativeElement.querySelectorAll('.asset-list').length).toBe(5);
    for (const viewport of fixture.nativeElement.querySelectorAll('.asset-list') as NodeListOf<HTMLElement>) expect(viewport.style.height).toBe('128px');
    expect(fixture.nativeElement.querySelector('.endpoint-list').style.height).toBe('280px');
    expect(fixture.nativeElement.textContent).toContain('Quantum-vulnerable public-key');
    expect(fixture.nativeElement.textContent).not.toContain('quantum_vulnerable');
    expect(fixture.nativeElement.textContent).toContain('TLS endpoint probe evidence');
    expect(fixture.nativeElement.textContent).toContain('1 endpoint records from source properties');
    expect(fixture.nativeElement.textContent).toContain('Recorded endpoint properties');
    expect(fixture.nativeElement.textContent).toContain('tls-scanner');
    expect(fixture.nativeElement.textContent).toContain('TLS_AES_128_GCM_SHA256');
    expect(fixture.nativeElement.textContent).toContain('Group classification: Quantum-vulnerable public-key');
    expect(fixture.nativeElement.textContent).toContain('Signature classification: Quantum-vulnerable public-key');
    expect(fixture.nativeElement.textContent).toContain('Group classification: Reduced quantum margin');
    expect(fixture.nativeElement.textContent).toContain('api.example.test');
    expect(fixture.nativeElement.textContent).toContain('Key-exchange group');
    expect(fixture.nativeElement.textContent).toContain('Authentication signature');
    expect(fixture.nativeElement.textContent).toContain('TLS 1.3 source-reported accepted groups');
    expect(fixture.nativeElement.textContent).toContain('tls.cipherSuite');
    expect(fixture.nativeElement.textContent).toContain('Declared dependency references: lib-ref');
    expect(fixture.nativeElement.textContent).toContain('Dependency reference resolution status is unknown.');
    expect(fixture.nativeElement.textContent).toContain('not observed runtime use or proof of deployment');
    fixture.nativeElement.querySelector('[aria-label="Algorithms"] button').click();
    fixture.detectChanges();
    expect(fixture.nativeElement.querySelector('pre').textContent).toContain('RSA-2048');
    fixture.nativeElement.querySelector('[aria-label="Cryptographic asset details"] button').click();
    fixture.detectChanges();
    expect(fixture.nativeElement.querySelector('pre')).toBeNull();
    fixture.nativeElement.querySelector('[aria-label="Certificates"] button').click();
    fixture.detectChanges();
    expect(fixture.nativeElement.textContent).toContain('Serial numbers may conflict');
    expect(fixture.nativeElement.textContent).toContain('schema fingerprint excludes the signature');
    expect(fixture.nativeElement.querySelector('pre').textContent).toContain('schema_serial_number');
    fixture.nativeElement.querySelector('[aria-label="Cryptographic asset details"] button').click();
    fixture.detectChanges();
    const loadedDocument = fixture.componentInstance.document!;
    const statuses = [
      ['incomplete', 'Dependency reference resolution is incomplete; some references may be missing.'],
      ['complete', 'Dependency reference resolution: complete for the reported list.'],
      ['unreported', 'Dependency references were not reported.'],
      [undefined, 'Dependency reference resolution status is unknown.'],
    ] as const;
    for (const [status, message] of statuses) {
      fixture.componentInstance.loadAssets(1);
      http.expectOne(r => r.url === '/api/v1/sboms/doc/crypto')
        .flush({ ...loadedDocument, endpoints: [{ ...loadedDocument.endpoints![0], dependency_refs_status: status }] });
      await fixture.whenStable();
      await new Promise(resolve => requestAnimationFrame(resolve));
      await fixture.whenStable();
      expect(fixture.nativeElement.textContent).toContain(message);
      expect(fixture.nativeElement.textContent).toContain('Declared dependency references: lib-ref');
    }
    fixture.componentInstance.loadAssets(1);
    http.expectOne(r => r.url === '/api/v1/sboms/doc/crypto')
      .flush({ ...loadedDocument, endpoints: [{ ...loadedDocument.endpoints![0], dependency_refs: [] }] });
    await fixture.whenStable();
    await new Promise(resolve => requestAnimationFrame(resolve));
    await fixture.whenStable();
    expect(fixture.nativeElement.textContent).toContain('No resolvable dependency references available.');
    fixture.componentInstance.loadAssets(1);
    http.expectOne(r => r.url === '/api/v1/sboms/doc/crypto').flush({ ...loadedDocument, endpoints: [] });
    await fixture.whenStable();
    expect(fixture.nativeElement.textContent).toContain('No supported TLS endpoint probe properties were found. Other properties may exist.');
    const versionInput = fixture.nativeElement.querySelector('#crypto-version') as HTMLInputElement;
    versionInput.value = '1';
    versionInput.dispatchEvent(new Event('input'));
    fixture.nativeElement.querySelector('form').dispatchEvent(new Event('submit'));
    fixture.detectChanges();
    expect(fixture.nativeElement.textContent).not.toContain('Showing version: 2');
    expect(fixture.nativeElement.querySelector('app-crypto-libraries')).toBeNull();
    http.expectOne(r => r.url === '/api/v1/projects/cncf%2Fexample/crypto')
      .flush('failure', { status: 500, statusText: 'error' });
    fixture.detectChanges();
    expect(fixture.nativeElement.querySelector('[role=alert]').textContent).toContain('Could not load');
    expect(fixture.nativeElement.textContent).not.toContain('Showing version: 2');
    fixture.destroy();
    http.verify();
  });

  it('paginates policy findings and cancels them when the version changes', async () => {
    await TestBed.configureTestingModule({
      imports: [CryptoPanelComponent],
      providers: [provideHttpClient(), provideHttpClientTesting()],
    }).compileComponents();
    const http = TestBed.inject(HttpTestingController);
    const fixture = TestBed.createComponent(CryptoPanelComponent);
    fixture.componentRef.setInput('name', 'example');
    fixture.detectChanges();
    http.expectOne(r => r.url === '/api/v1/projects/example/crypto').flush({
      project: 'example', version: '2', total: 0, page: 1, page_size: 50, data: [],
    });
    http.expectOne(r => r.url === '/api/v1/crypto/summary').flush({
      total: 1, quantum_vulnerable: 1, quantum_reduced: 0, pqc: 0, hybrid: 0, unknown: 0, primitives: [],
    });
    http.expectOne(r => r.url === '/api/v1/crypto/policy').flush({
      data: [{ name: 'RSA', findings: [{ status: 'violation', rule_id: 'deny-rsa' }] }],
      total: 51, page: 1, page_size: 50, policy_present: true,
    });
    fixture.detectChanges();
    http.expectOne(r => r.url === '/api/v1/crypto/libraries').flush({ data: [], total: 0, page: 1, page_size: 50 });
    expect(fixture.nativeElement.querySelector('[aria-label="Cryptography policy findings"]').style.height).toBe('112px');
    expect(fixture.componentInstance.policy?.data[0].findings[0].status).toBe('violation');
    fixture.componentInstance.loadPolicy(2);
    const pending = http.expectOne(r => r.url === '/api/v1/crypto/policy' && r.params.get('page') === '2');
    fixture.componentInstance.version = '1';
    fixture.componentInstance.loadVersion();
    expect(pending.cancelled).toBe(true);
    expect(fixture.componentInstance.policy).toBeNull();
    http.expectOne(r => r.url === '/api/v1/projects/example/crypto').flush({
      project: 'example', version: '', total: 0, page: 1, page_size: 50, data: [],
    });
    fixture.detectChanges();
    expect(fixture.nativeElement.textContent).toContain('Policy and library views by version are unavailable');
    expect(fixture.nativeElement.querySelector('app-crypto-libraries')).toBeNull();
    fixture.destroy();
    http.verify();
  });
});
