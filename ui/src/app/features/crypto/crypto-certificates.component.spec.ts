import { TestBed } from '@angular/core/testing';
import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { provideRouter } from '@angular/router';
import { CryptoCertificatesComponent } from './crypto-certificates.component';

describe('CryptoCertificatesComponent', () => {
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
