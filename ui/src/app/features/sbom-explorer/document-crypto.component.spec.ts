import { TestBed } from '@angular/core/testing';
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
});
