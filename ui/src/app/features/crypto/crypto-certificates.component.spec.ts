import { TestBed } from '@angular/core/testing';
import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { provideRouter } from '@angular/router';
import { CryptoCertificatesComponent } from './crypto-certificates.component';

describe('CryptoCertificatesComponent', () => {
  it('fits a short certificate list and caps a longer list at three rows', async () => {
    await TestBed.configureTestingModule({
      imports: [CryptoCertificatesComponent],
      providers: [provideHttpClient(), provideHttpClientTesting(), provideRouter([])],
    }).compileComponents();
    const http = TestBed.inject(HttpTestingController);
    const fixture = TestBed.createComponent(CryptoCertificatesComponent);
    fixture.detectChanges();
    const certificate = {
      name: 'API certificate', project: 'example', sbom_id: 'doc', version: '1',
      cluster: '', namespace: '', properties: {
        assetType: 'certificate',
        certificateProperties: { notValidAfter: '2027-01-15T00:00:00Z', issuerName: 'Example CA' },
      },
    };
    for (const [count, height] of [[1, '112px'], [5, '336px']] as const) {
      http.expectOne(r => r.url === '/api/v1/crypto/certificates').flush({
        data: Array.from({ length: count }, () => certificate), total: count, page: 1, page_size: 50,
      });
      fixture.detectChanges();
      await fixture.whenStable();
      await new Promise(resolve => requestAnimationFrame(resolve));
      fixture.detectChanges();
      expect(fixture.nativeElement.querySelector('cdk-virtual-scroll-viewport').style.height).toBe(height);
      expect(fixture.nativeElement.textContent).toContain('Jan 15, 2027');
      expect(fixture.nativeElement.querySelector('.certificate').tabIndex).toBe(0);
      fixture.componentInstance.load(1);
    }
    http.expectOne(r => r.url === '/api/v1/crypto/certificates').flush({ data: [], total: 0, page: 1, page_size: 50 });
    fixture.changeDetectorRef.markForCheck();
    fixture.detectChanges();
    expect(fixture.nativeElement.querySelector('cdk-virtual-scroll-viewport')).toBeNull();
    expect(fixture.nativeElement.textContent).toContain('No declared certificates with a known expiry');
    fixture.destroy();
    http.verify();
  });

  it('paginates the selected project and surfaces errors without claiming coverage', async () => {
    await TestBed.configureTestingModule({
      imports: [CryptoCertificatesComponent],
      providers: [provideHttpClient(), provideHttpClientTesting(), provideRouter([])],
    }).compileComponents();
    const http = TestBed.inject(HttpTestingController);
    const fixture = TestBed.createComponent(CryptoCertificatesComponent);
    fixture.componentRef.setInput('project', 'project/a');
    fixture.componentRef.setInput('historical', true);
    fixture.detectChanges();
    const first = http.expectOne(r => r.url === '/api/v1/crypto/certificates');
    expect(first.request.params.get('project')).toBe('project/a');
    expect(first.request.params.get('expires_within')).toBe('90d');
    expect(first.request.params.get('historical')).toBe('true');
    first.flush({ data: [], total: 51, page: 1, page_size: 50 });
    fixture.detectChanges();
    expect(fixture.nativeElement.textContent).toContain('uninspected documents are not counted');
    fixture.componentInstance.load(2);
    const second = http.expectOne(r => r.url === '/api/v1/crypto/certificates');
    expect(second.request.params.get('page')).toBe('2');
    second.flush('failure', { status: 500, statusText: 'error' });
    fixture.detectChanges();
    expect(fixture.nativeElement.querySelector('[role=alert]').textContent).toContain('Could not load');
    fixture.destroy();
    http.verify();
  });
});
