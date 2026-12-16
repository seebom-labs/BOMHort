import { TestBed } from '@angular/core/testing';
import { provideRouter } from '@angular/router';
import { of } from 'rxjs';
import { SbomCompareComponent } from './sbom-compare.component';
import { ApiService } from '../../core/api.service';

describe('SbomCompareComponent', () => {
  it('loads diff and renders summary counts', async () => {
    const apiMock = {
      getSboms: () => of({ data: [], total: 0, page: 1, page_size: 200 }),
      compareSBOMs: () => of({
        sbom_id_a: 'a',
        sbom_id_b: 'b',
        added: [{ name: 'new-pkg', version: '1.0.0', purl: 'pkg:npm/new-pkg@1.0.0' }],
        removed: [],
        changed: [{ name: 'openssl', old_version: '3.0.1', new_version: '3.0.2', old_purl: 'pkg:generic/openssl@3.0.1', new_purl: 'pkg:generic/openssl@3.0.2' }],
        unchanged_count: 5,
        divergence: [{ name: 'curl', purl: 'pkg:generic/curl@8.0', depth: 1, changed_count: 1 }],
        vulnerabilities: { added: [], removed: ['CVE-2024-1'], fixed: ['CVE-2024-1'] },
      }),
    };

    await TestBed.configureTestingModule({
      imports: [SbomCompareComponent],
      providers: [provideRouter([]), { provide: ApiService, useValue: apiMock }],
    }).compileComponents();

    const fixture = TestBed.createComponent(SbomCompareComponent);
    fixture.componentInstance.sbomA = 'a';
    fixture.componentInstance.sbomB = 'b';
    fixture.componentInstance.runCompare();
    fixture.detectChanges();

    const text = fixture.nativeElement.textContent;
    expect(text).toContain('+1 added');
    expect(text).toContain('~1 changed');
    expect(text).toContain('curl');
  });
});
