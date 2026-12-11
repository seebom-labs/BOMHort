import { TestBed } from '@angular/core/testing';
import { CryptoStatusComponent } from './crypto-status.component';

describe('CryptoStatusComponent', () => {
  it('distinguishes uninspected, inspected empty, and inspected documents with assets', () => {
    const fixture = TestBed.createComponent(CryptoStatusComponent);
    fixture.detectChanges();
    expect(fixture.nativeElement.textContent).toContain('Crypto not inspected');

    fixture.componentRef.setInput('inspected', true);
    fixture.componentRef.setInput('count', 0);
    fixture.detectChanges();
    expect(fixture.nativeElement.textContent).toContain('Crypto inspected: 0 assets');

    fixture.componentRef.setInput('count', 2);
    fixture.detectChanges();
    expect(fixture.nativeElement.textContent).toContain('Crypto inspected: 2 assets');

    fixture.componentRef.setInput('count', undefined);
    fixture.detectChanges();
    expect(fixture.nativeElement.textContent).toContain('asset count unavailable');
  });
});
