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
});
