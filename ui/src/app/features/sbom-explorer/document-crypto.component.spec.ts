import { TestBed } from '@angular/core/testing';
import { CdkVirtualScrollViewport } from '@angular/cdk/scrolling';
import { CryptoAsset, CryptoDocument } from '../../core/crypto.models';
import { DocumentCryptoComponent } from './document-crypto.component';

describe('DocumentCryptoComponent', () => {
  const asset: CryptoAsset = {
    ref: 'ref', name: 'RSA', quantum_class: 'quantum_vulnerable', used_by_refs: ['component'],
    properties: { assetType: 'algorithm' },
  };
  const document: CryptoDocument = { inspected: true, total: 1, page: 1, page_size: 50, data: [asset] };

  it('explains empty and uninspected states and clears selected metadata on page change', () => {
    const fixture = TestBed.createComponent(DocumentCryptoComponent);
    fixture.componentRef.setInput('document', { ...document, inspected: false, total: 0, data: [] });
    fixture.detectChanges();
    expect(fixture.nativeElement.textContent).toContain('not been inspected');
    fixture.componentRef.setInput('document', { ...document, total: 0, data: [] });
    fixture.detectChanges();
    expect(fixture.nativeElement.textContent).toContain('No cryptographic assets were declared');
    fixture.componentRef.setInput('document', document);
    fixture.detectChanges();
    fixture.componentInstance.selected = asset;
    fixture.componentRef.setInput('document', { ...document, page: 2 });
    fixture.detectChanges();
    expect(fixture.componentInstance.selected).toBeNull();
  });

  it('shows suite classifications and unresolved references separately', async () => {
    vi.spyOn(CdkVirtualScrollViewport.prototype, 'getViewportSize').mockReturnValue(2000);
    const fixture = TestBed.createComponent(DocumentCryptoComponent);
    fixture.componentRef.setInput('document', { ...document, data: [{
      ...asset, name: 'TLS', suite_indicators: [
        { name: 'example', classes: ['quantum_vulnerable', 'pqc'], unresolved_refs: 1 },
      ],
    }] });
    fixture.autoDetectChanges();
    await fixture.whenStable();
    await new Promise((resolve) => requestAnimationFrame(resolve));
    await fixture.whenStable();
    expect(fixture.nativeElement.textContent).toContain('Suite example');
    expect(fixture.nativeElement.textContent).toContain('Quantum-vulnerable public-key');
    expect(fixture.nativeElement.textContent).toContain('Post-quantum algorithm');
    expect(fixture.nativeElement.textContent).toContain('1 unknown or ambiguous references');
  });

  it('keeps endpoint probe values, accepted groups and dependency references distinct', async () => {
    const fixture = TestBed.createComponent(DocumentCryptoComponent);
    fixture.componentRef.setInput('document', {
      ...document,
      source: { timestamp: '2026-12-09T12:34:56Z', tools: ['scanner-a', 'scanner-b'], description: 'Source record' },
      endpoints: [{
        ref: 'endpoint-ref', name: 'payments.example.test',
        default_probe: {
          group: 'x25519-probe', group_class: 'quantum_vulnerable',
          signature: 'rsa-signature', signature_class: 'pqc', cipher_suite: 'default-suite',
        },
        tls12_probe: {
          group: 'p256-probe', group_class: 'quantum_reduced',
          signature: 'ecdsa-signature', signature_class: 'unknown', cipher_suite: 'tls12-suite',
        },
        tls13_accepted_groups: ['x25519-supported'],
        tls12_accepted_groups: ['p256-supported'],
        ambiguous_properties: ['tls.cipherSuite'],
        ambiguous_ref: true,
        dependency_refs: ['library-ref'],
        dependency_refs_truncated: true,
      }],
      endpoints_truncated: true,
    });
    fixture.autoDetectChanges();
    await fixture.whenStable();
    await new Promise(resolve => requestAnimationFrame(resolve));
    await fixture.whenStable();
    const text = fixture.nativeElement.textContent as string;
    expect(text).toContain('payments.example.test');
    expect(text).toContain('Source reference: endpoint-ref');
    expect(text).toContain('2026-12-09T12:34:56Z');
    expect(text).toContain('scanner-a, scanner-b');
    expect(text).toContain('x25519-probe');
    expect(text).toContain('rsa-signature');
    expect(text).toContain('default-suite');
    expect(text).toContain('p256-probe');
    expect(text).toContain('ecdsa-signature');
    expect(text).toContain('tls12-suite');
    expect(text).toContain('TLS 1.3 source-reported accepted groups: x25519-supported');
    expect(text).toContain('TLS 1.2 source-reported accepted groups: p256-supported');
    expect(text).toContain('Ambiguous properties: tls.cipherSuite');
    expect(text).toContain('Reference is missing, duplicated, or invalid');
    expect(text).toContain('Declared dependency references: library-ref');
    expect(text).toContain('Dependency reference resolution status is unknown.');
    expect(text).toContain('list truncated');
    expect(text).toContain('Dependency links are document declarations, not observed runtime use');
    expect(text).toContain("BOMHort's extraction limit");
    expect(text).toContain('Group classification: Quantum-vulnerable public-key');
    expect(text).toContain('Signature classification: Post-quantum algorithm');
    expect(text).toContain('Group classification: Reduced quantum margin');
    expect(text).toContain('Signature classification: Unknown or other');
    expect(text).toContain('they are not an overall readiness assessment');
    expect(fixture.nativeElement.querySelector('.endpoints-list').getAttribute('style')).toContain('height: 320px');
    const current = fixture.componentInstance.document;
    fixture.componentRef.setInput('document', { ...current, endpoints: [{ ...current.endpoints![0], dependency_refs: [] }] });
    await fixture.whenStable();
    await new Promise(resolve => requestAnimationFrame(resolve));
    await fixture.whenStable();
    expect(fixture.nativeElement.textContent).toContain('No resolvable dependency references available.');
  });

  it('distinguishes dependency resolution statuses even when references are present', async () => {
    vi.spyOn(CdkVirtualScrollViewport.prototype, 'getViewportSize').mockReturnValue(2000);
    const fixture = TestBed.createComponent(DocumentCryptoComponent);
    const endpoint = {
      ref: 'endpoint', name: 'endpoint',
      default_probe: { group: '', group_class: 'unknown' as const, signature: '', signature_class: 'unknown' as const, cipher_suite: '' },
      tls12_probe: { group: '', group_class: 'unknown' as const, signature: '', signature_class: 'unknown' as const, cipher_suite: '' },
      tls13_accepted_groups: [], tls12_accepted_groups: [], ambiguous_properties: [], ambiguous_ref: false,
      dependency_refs: ['library'], dependency_refs_truncated: false,
    };
    const cases = [
      ['incomplete', 'Dependency reference resolution is incomplete; some references may be missing.'],
      ['complete', 'Dependency reference resolution: complete for the reported list.'],
      ['unreported', 'Dependency references were not reported.'],
      [undefined, 'Dependency reference resolution status is unknown.'],
    ] as const;
    for (const [status, message] of cases) {
      fixture.componentRef.setInput('document', { ...document, endpoints: [{ ...endpoint, dependency_refs_status: status }] });
      fixture.detectChanges();
      await fixture.whenStable();
      await new Promise(resolve => requestAnimationFrame(resolve));
      await fixture.whenStable();
      expect(fixture.nativeElement.textContent).toContain(message);
      expect(fixture.nativeElement.textContent).toContain('Declared dependency references: library');
    }
  });

  it('distinguishes no endpoint evidence from an older snapshot without endpoint data', () => {
    const fixture = TestBed.createComponent(DocumentCryptoComponent);
    fixture.componentRef.setInput('document', {
      ...document, total: 0, data: [], endpoints: [],
      source: { timestamp: '2026-12-09T12:34:56Z', tools: [], description: '' },
    });
    fixture.detectChanges();
    expect(fixture.nativeElement.textContent).toContain('No supported TLS endpoint probe properties were found. Other properties may exist.');
    fixture.componentRef.setInput('document', { ...document, total: 0, data: [], endpoints: [] });
    fixture.detectChanges();
    expect(fixture.nativeElement.textContent).toContain('older snapshots may not preserve it');
    expect(fixture.nativeElement.textContent).toContain('not evidence that no endpoints exist');
  });

  it('renders source-declared algorithm and certificate details with related asset links', async () => {
    const signature: CryptoAsset = {
      ref: 'signature-ref', name: 'ECDSA', quantum_class: 'unknown', used_by_refs: [],
      properties: { assetType: 'algorithm' },
    };
    const key: CryptoAsset = {
      ref: 'public-key-ref', name: 'Public key', quantum_class: 'unknown', used_by_refs: [],
      properties: { assetType: 'related-crypto-material' },
    };
    const certificate: CryptoAsset = {
      ref: 'certificate-ref', name: 'Certificate', quantum_class: 'unknown', used_by_refs: [], signature_algorithm: 'ECDSA',
      properties: {
        assetType: 'certificate',
        algorithmProperties: {
          primitive: 'signature', parameterSetIdentifier: 'P-256', curve: 'secp256r1',
          classicalSecurityLevel: 128, nistQuantumSecurityLevel: 1, cryptoFunctions: ['verify'],
        },
        certificateProperties: {
          subjectName: 'CN=app.example.test', issuerName: 'CN=Test CA',
          notValidBefore: '2026-01-01T00:00:00Z', notValidAfter: '2027-01-01T00:00:00Z',
          signatureAlgorithmRef: 'signature-ref', subjectPublicKeyRef: 'public-key-ref',
        },
      },
    };
    const fixture = TestBed.createComponent(DocumentCryptoComponent);
    vi.spyOn(CdkVirtualScrollViewport.prototype, 'getViewportSize').mockReturnValue(2000);
    fixture.componentRef.setInput('document', { ...document, total: 3, data: [certificate, signature, key] });
    fixture.autoDetectChanges();
    await fixture.whenStable();
    await new Promise(resolve => requestAnimationFrame(resolve));
    await fixture.whenStable();
    Array.from(fixture.nativeElement.querySelectorAll('.asset-heading button') as NodeListOf<HTMLButtonElement>)[0].click();
    await fixture.whenStable();
    const text = fixture.nativeElement.textContent as string;
    expect(text).toContain('Classical security strength (source-declared)');
    expect(text).toContain('128 bits');
    expect(text).toContain('NIST quantum security category (source-declared; not a certification)');
    expect(text).toContain('Category 1');
    expect(text).toContain('Source-declared functions');
    expect(text).toContain('verify');
    expect(getComputedStyle(fixture.nativeElement.querySelector('.asset-functions')).paddingInlineStart).not.toBe('0px');
    expect(text).toContain('CN=app.example.test');
    expect(text).toContain('CN=Test CA');
    expect(text).toContain('2026-01-01T00:00:00Z');
    expect(text).toContain('2027-01-01T00:00:00Z');
    expect(text).toContain('Signature algorithm');
    expect(text).toContain('Subject public key');
    expect(text).toContain('Declared reference (public-key-ref)');
    expect(text).not.toContain('View Public key');
    expect(fixture.nativeElement.querySelector('details summary')?.textContent).toContain('Raw asset JSON');
    Array.from(fixture.nativeElement.querySelectorAll('button') as NodeListOf<HTMLButtonElement>)
      .find(button => button.textContent.includes('View ECDSA'))!.click();
    fixture.detectChanges();
    expect(fixture.componentInstance.selected).toBe(signature);
    fixture.componentInstance.document = { ...fixture.componentInstance.document, data: [signature, { ...signature, name: 'Duplicate ref' }] };
    expect(fixture.componentInstance.findSignatureAsset(certificate)).toBeUndefined();
  });

  it('only links signatures with document-wide backend evidence across asset pages', async () => {
    vi.spyOn(CdkVirtualScrollViewport.prototype, 'getViewportSize').mockReturnValue(2000);
    const signature: CryptoAsset = {
      ...asset, ref: 'sig', name: 'ECDSA', properties: { assetType: 'algorithm' },
    };
    const key: CryptoAsset = {
      ...asset, ref: 'key', name: 'Public key', properties: { assetType: 'related-crypto-material' },
    };
    const certificate: CryptoAsset = {
      ...asset, ref: 'cert', name: 'Certificate',
      properties: { assetType: 'certificate', certificateProperties: {
        subjectName: '', issuerName: '', notValidAfter: '', signatureAlgorithmRef: 'sig', subjectPublicKeyRef: 'key',
      } },
    };
    const fixture = TestBed.createComponent(DocumentCryptoComponent);
    const page = (data: CryptoAsset[], number: number, total = 5) => ({ ...document, total, page: number, page_size: 3, data });
    fixture.componentRef.setInput('document', page([certificate, signature, key], 1));
    fixture.autoDetectChanges();
    const show = async (data: CryptoAsset[], selected: CryptoAsset, total = 5) => {
      fixture.componentRef.setInput('document', page([selected, ...data], 1, total));
      await fixture.whenStable();
      await new Promise(resolve => requestAnimationFrame(resolve));
      await fixture.whenStable();
      (fixture.nativeElement.querySelector('[aria-label="View metadata for Certificate"]') as HTMLButtonElement).click();
      await fixture.whenStable();
      return fixture.nativeElement.querySelector('[aria-label="Certificate properties"]') as HTMLElement;
    };

    // Both refs also occur on another page; the backend therefore omitted signature_algorithm.
    let details = await show([signature, key], certificate);
    expect(details.textContent).toContain('Declared reference (sig)');
    expect(details.textContent).toContain('Declared reference (key)');
    expect(details.querySelector('button')).toBeNull();
    fixture.componentRef.setInput('document', page([{ ...signature, name: 'Duplicate ECDSA' }, { ...key, name: 'Duplicate key' }], 2));
    await fixture.whenStable();
    expect(fixture.componentInstance.selected).toBeNull();
    expect(fixture.componentInstance.findSignatureAsset(certificate)).toBeUndefined();

    // A non-crypto component may also duplicate a ref, even when every crypto asset is on one page.
    details = await show([signature, key], certificate, 3);
    expect(details.querySelector('button')).toBeNull();
    expect(details.textContent).toContain('Declared reference (sig)');

    const resolved = { ...certificate, signature_algorithm: 'ECDSA' };
    details = await show([signature], resolved);
    expect(details.textContent).toContain('ECDSA');
    expect(details.querySelector('button')?.textContent).toContain('View ECDSA');
    details = await show([key], resolved);
    expect(details.textContent).toContain('ECDSA (sig)');
    expect(details.querySelector('button')).toBeNull();
    expect(details.textContent).toContain('Declared reference (key)');

    const missing = { ...certificate, properties: { ...certificate.properties, certificateProperties: {
      ...certificate.properties.certificateProperties!, signatureAlgorithmRef: 'missing', subjectPublicKeyRef: 'missing-key',
    } } };
    details = await show([signature], missing);
    expect(details.textContent).toContain('Declared reference (missing)');
    expect(details.textContent).toContain('Declared reference (missing-key)');
    expect(details.querySelector('button')).toBeNull();
  });

  it('does not present source category zero as a valid NIST category', async () => {
    vi.spyOn(CdkVirtualScrollViewport.prototype, 'getViewportSize').mockReturnValue(2000);
    const fixture = TestBed.createComponent(DocumentCryptoComponent);
    fixture.componentRef.setInput('document', {
      ...document,
      data: [{
        ...asset,
        properties: { assetType: 'algorithm', algorithmProperties: {
          primitive: 'signature', parameterSetIdentifier: '', curve: '',
          classicalSecurityLevel: null, nistQuantumSecurityLevel: 0,
        } },
      }],
    });
    fixture.autoDetectChanges();
    await fixture.whenStable();
    await new Promise(resolve => requestAnimationFrame(resolve));
    await fixture.whenStable();
    (fixture.nativeElement.querySelector('.asset-heading button') as HTMLButtonElement).click();
    await fixture.whenStable();
    expect(fixture.nativeElement.textContent).toContain('Source reports no quantum security category (0)');
    expect(fixture.nativeElement.textContent).not.toContain('Category 0');
  });

  it('shows only source-reported certificate evidence and handles absent fields', async () => {
    vi.spyOn(CdkVirtualScrollViewport.prototype, 'getViewportSize').mockReturnValue(2000);
    const fixture = TestBed.createComponent(DocumentCryptoComponent);
    const certificate: CryptoAsset = {
      ...asset, name: 'Certificate', properties: { assetType: 'certificate' },
      certificate_evidence: { serial_number: '00AB12', sha256_fingerprint: 'ab'.repeat(32) },
    };
    const show = async (item: CryptoAsset) => {
      fixture.componentRef.setInput('document', { ...document, data: [item] });
      fixture.detectChanges();
      await fixture.whenStable();
      await new Promise(resolve => requestAnimationFrame(resolve));
      await fixture.whenStable();
      (fixture.nativeElement.querySelector('.asset-heading button') as HTMLButtonElement).click();
      await fixture.whenStable();
      return fixture.nativeElement.querySelector('[aria-label="Source-reported certificate evidence"]') as HTMLElement | null;
    };
    const details = await show(certificate);
    expect(details?.textContent).toContain('Source-reported certificate evidence (not verified)');
    expect(details?.textContent).toContain('X.509 serial number');
    expect(details?.textContent).toContain('00AB12');
    expect(details?.textContent).toContain('SHA-256 fingerprint');
    expect(details?.textContent).toContain('ab'.repeat(32));
    const partial = await show({ ...certificate, certificate_evidence: { serial_number: '00AB12' } });
    expect(partial?.textContent).toContain('00AB12');
    expect(partial?.textContent).not.toContain('SHA-256 fingerprint');
    const fingerprintOnly = await show({ ...certificate, certificate_evidence: { sha256_fingerprint: 'ab'.repeat(32) } });
    expect(fingerprintOnly?.textContent).toContain('ab'.repeat(32));
    expect(fingerprintOnly?.textContent).not.toContain('X.509 serial number');
    const both = await show({ ...certificate, certificate_evidence: {
      serial_number: 'B2', schema_serial_number: '00A1',
      sha256_fingerprint: 'ab'.repeat(32), schema_fingerprint: { alg: 'SHA-256', content: 'cd'.repeat(32) },
    } });
    expect(both?.textContent).toContain('Serial number (CycloneDX certificateProperties)');
    expect(both?.textContent).toContain('X.509 serial number (component property)');
    expect(both?.textContent).toContain('excluding signature');
    expect(both?.textContent).toContain('scope unspecified');
    expect(both?.textContent).toContain('serial numbers conflict');
    expect(both?.textContent).toContain('cd'.repeat(32));
    const matching = await show({ ...certificate, certificate_evidence: { serial_number: 'a1', schema_serial_number: '00A1' } });
    expect(matching?.textContent).not.toContain('serial numbers conflict');
    const empty = await show({ ...certificate, certificate_evidence: {} });
    expect(empty?.textContent).not.toContain('Source-reported certificate evidence');
    expect(await show({ ...certificate, certificate_evidence: undefined })).toBeNull();
  });
});
