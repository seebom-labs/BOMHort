import { TestBed } from '@angular/core/testing';
import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { provideRouter } from '@angular/router';
import { VersionSkewComponent } from './version-skew.component';

describe('VersionSkewComponent project links (#862)', () => {
  beforeEach(async () => {
    await TestBed.configureTestingModule({
      imports: [VersionSkewComponent],
      providers: [provideHttpClient(), provideHttpClientTesting(), provideRouter([])],
    }).compileComponents();
  });

  it('scopes the Document Explorer to the clicked project instead of searching for its name', () => {
    const fixture = TestBed.createComponent(VersionSkewComponent);
    fixture.detectChanges();
    const http = TestBed.inject(HttpTestingController);
    http
      .expectOne((r) => r.url.endsWith('/stats/version-skew'))
      .flush({
        total_skewed_packages: 1,
        page: 1,
        page_size: 50,
        items: [
          {
            package_name: 'lodash',
            purl: 'pkg:npm/lodash',
            version_count: 2,
            project_count: 2,
            is_direct_in_count: 0,
            versions: [{ version: '4.18.0', project_count: 1, projects: ['payments'] }],
          },
        ],
      });
    fixture.detectChanges();
    (fixture.nativeElement as HTMLElement).querySelector<HTMLElement>('tbody tr')!.click();
    fixture.detectChanges();

    const link = (fixture.nativeElement as HTMLElement).querySelector('a.project-tag');
    expect(link!.getAttribute('href')).toBe('/sboms?project=payments');
  });
});
