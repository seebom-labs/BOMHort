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
    expect(text).toContain('list truncated');
    expect(text).toContain('Dependency links are document declarations, not observed runtime use');
    expect(text).toContain("BOMHort's extraction limit");
    expect(text).toContain('Group classification: Quantum-vulnerable public-key');
    expect(text).toContain('Signature classification: Post-quantum algorithm');
    expect(text).toContain('Group classification: Reduced quantum margin');
    expect(text).toContain('Signature classification: Unknown or other');
    expect(text).toContain('they are not an overall readiness assessment');
    expect(fixture.nativeElement.querySelector('.endpoints-list').getAttribute('style')).toContain('height: 320px');
  });

  it('distinguishes no endpoint evidence from an older snapshot without endpoint data', () => {
    const fixture = TestBed.createComponent(DocumentCryptoComponent);
    fixture.componentRef.setInput('document', {
      ...document, total: 0, data: [], endpoints: [],
      source: { timestamp: '2026-12-09T12:34:56Z', tools: [], description: '' },
    });
    fixture.detectChanges();
    expect(fixture.nativeElement.textContent).toContain('No TLS endpoint probe properties were reported');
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
      ref: 'certificate-ref', name: 'Certificate', quantum_class: 'unknown', used_by_refs: [],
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
    fixture.componentRef.setInput('document', { ...document, data: [certificate, signature, key] });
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
    expect(fixture.nativeElement.querySelector('details summary')?.textContent).toContain('Raw asset JSON');
    Array.from(fixture.nativeElement.querySelectorAll('button') as NodeListOf<HTMLButtonElement>)
      .find(button => button.textContent.includes('View ECDSA'))!.click();
    fixture.detectChanges();
    expect(fixture.componentInstance.selected).toBe(signature);
    fixture.componentInstance.document = { ...fixture.componentInstance.document, data: [signature, { ...signature, name: 'Duplicate ref' }] };
    expect(fixture.componentInstance.findAsset('signature-ref')).toBeUndefined();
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
});
