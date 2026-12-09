import { TestBed } from '@angular/core/testing';
import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { CryptoAgilityComponent } from './crypto-agility.component';

describe('CryptoAgilityComponent', () => {
  it('uses the complete selected scope and clears stale indicators on change', () => {
    TestBed.configureTestingModule({
      imports: [CryptoAgilityComponent],
      providers: [provideHttpClient(), provideHttpClientTesting()],
    });
    const http = TestBed.inject(HttpTestingController);
    const fixture = TestBed.createComponent(CryptoAgilityComponent);
    fixture.componentRef.setInput('project', 'example');
    fixture.componentRef.setInput('version', '2');
    fixture.componentRef.setInput('cluster', 'prod');
    fixture.detectChanges();
    fixture.componentInstance.load();
    const request = http.expectOne(r => r.url === '/api/v1/crypto/agility');
    expect(request.request.params.get('project')).toBe('example');
    expect(request.request.params.get('version')).toBe('2');
    expect(request.request.params.get('cluster')).toBe('prod');
    request.flush({
      suites: 3, suites_pqc: 1, suites_hybrid: 1, suites_unresolved: 2,
      protocols_without_suite_indicators: 1, algorithms_without_function: 4,
      functions: [{ function: 'sign', algorithms: 2 }],
    });
    fixture.detectChanges();
    expect(fixture.nativeElement.textContent).toContain('3 declared suites');
    expect(fixture.nativeElement.textContent).toContain('sign: 2');
    expect(fixture.nativeElement.textContent).toContain('do not establish a hybrid');
    fixture.componentRef.setInput('version', '3');
    fixture.detectChanges();
    expect(fixture.nativeElement.textContent).not.toContain('sign: 2');
    fixture.componentInstance.load();
    http.expectOne(r => r.url === '/api/v1/crypto/agility').flush({}, { status: 500, statusText: 'error' });
    fixture.detectChanges();
    expect(fixture.nativeElement.querySelector('[role=alert]').textContent).toContain('Could not load');
    fixture.destroy();
    http.verify();
  });
});
