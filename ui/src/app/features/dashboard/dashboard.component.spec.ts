import { TestBed } from '@angular/core/testing';
import { provideHttpClient } from '@angular/common/http';
import { provideHttpClientTesting } from '@angular/common/http/testing';
import { provideRouter } from '@angular/router';
import { of, Subject, throwError } from 'rxjs';
import { vi } from 'vitest';
import { ApiService } from '../../core/api.service';
import { ClusterListItem, DashboardStats, OSVStatus } from '../../core/api.models';
import { CryptoSummary } from '../../core/crypto.models';
import { DashboardComponent } from './dashboard.component';

describe('DashboardComponent', () => {
  beforeEach(async () => {
    await TestBed.configureTestingModule({
      imports: [DashboardComponent],
      providers: [
        provideHttpClient(),
        provideHttpClientTesting(),
        provideRouter([]),
      ],
    }).compileComponents();
  });

  it('should create', () => {
    const fixture = TestBed.createComponent(DashboardComponent);
    const component = fixture.componentInstance;
    expect(component).toBeTruthy();
  });

  it('should show loading initially', () => {
    const fixture = TestBed.createComponent(DashboardComponent);
    fixture.detectChanges();
    const compiled = fixture.nativeElement as HTMLElement;
    expect(compiled.querySelector('.loading-state')?.textContent).toContain('Loading');
  });

  it('shows not-approved licenses as their own chart segment', () => {
    const api = TestBed.inject(ApiService);
    vi.spyOn(api, 'getDashboardStats').mockReturnValue(of({
      critical_vulns: 0, high_vulns: 0, medium_vulns: 0, low_vulns: 0,
      exempted_packages: 1,
      license_breakdown: { permissive: 10, copyleft: 2, unapproved: 3, unknown: 4 },
    } as unknown as DashboardStats));
    const fixture = TestBed.createComponent(DashboardComponent);
    fixture.detectChanges();
    const segments = fixture.componentInstance.licenseSegments;
    expect(segments.map((x) => x.label)).toEqual(['Permissive', 'Copyleft', 'Not Approved', 'Exempted', 'Unknown']);
    expect(segments.find((x) => x.label === 'Not Approved')?.value).toBe(3);
    expect(segments.find((x) => x.label === 'Unknown')?.value).toBe(4);
  });

  it('filters the stats by the selected cluster', () => {
    const api = TestBed.inject(ApiService);
    vi.spyOn(api, 'getClusters').mockReturnValue(of([{ name: '' }, { name: 'prod-eu' }] as unknown as ClusterListItem[]));
    const stats = vi.spyOn(api, 'getDashboardStats').mockReturnValue(of({ license_breakdown: {} } as unknown as DashboardStats));
    const fixture = TestBed.createComponent(DashboardComponent);
    fixture.detectChanges();
    const select = fixture.nativeElement.querySelector('.cluster-filter select') as HTMLSelectElement;
    expect([...select.options].map((o) => o.value)).toEqual(['', 'prod-eu']);
    select.value = 'prod-eu';
    select.dispatchEvent(new Event('change'));
    expect(stats).toHaveBeenLastCalledWith({ cluster: 'prod-eu' });
  });

  it('shows no OSV strip in remote mode', () => {
    const api = TestBed.inject(ApiService);
    vi.spyOn(api, 'getOSVStatus').mockReturnValue(of({ mode: 'remote', stale: false } as OSVStatus));
    const fixture = TestBed.createComponent(DashboardComponent);
    fixture.detectChanges();
    expect(fixture.nativeElement.querySelector('.osv-status')).toBeNull();
  });

  it('warns when the local OSV evaluation is incomplete', () => {
    const api = TestBed.inject(ApiService);
    vi.spyOn(api, 'getOSVStatus').mockReturnValue(of({
      mode: 'local', state: 'incomplete', stale: false, age_seconds: 120,
      snapshot: { id: 'abc', created_at: '', global: false, ecosystems: ['Debian'], records: 1 },
      coverage: { at: '', snapshot_id: 'abc', checked: 10, incomplete: 3, reasons: { 'unsupported-ecosystem': 3 }, missing_ecosystems: [] },
    } as OSVStatus));
    const fixture = TestBed.createComponent(DashboardComponent);
    fixture.detectChanges();
    const strip = fixture.nativeElement.querySelector('.osv-status') as HTMLElement;
    expect(strip.classList).toContain('osv-warning');
    expect(strip.getAttribute('role')).toBe('status');
    expect(strip.textContent).toContain('3 of 10 packages');
  });

  it('drops a stale stats response when the cluster changes', () => {
    const api = TestBed.inject(ApiService);
    const slow = new Subject<DashboardStats>();
    vi.spyOn(api, 'getDashboardStats')
      .mockReturnValueOnce(slow)
      .mockReturnValue(of({ total_sboms: 2, license_breakdown: {} } as unknown as DashboardStats));
    const fixture = TestBed.createComponent(DashboardComponent);
    fixture.detectChanges();
    fixture.componentInstance.setCluster('prod-eu');
    slow.next({ total_sboms: 99, license_breakdown: {} } as unknown as DashboardStats);
    expect(fixture.componentInstance.stats?.total_sboms).toBe(2);
  });

  it('labels certificate counts as fleet-wide and does not turn errors into zero', () => {
    const api = TestBed.inject(ApiService);
    vi.spyOn(api, 'getDashboardStats').mockReturnValue(of({ license_breakdown: {} } as unknown as DashboardStats));
    const certificates = vi.spyOn(api, 'getCryptoCertificates').mockReturnValue(of({ data: [], total: 3, page: 1, page_size: 50 }));
    const fixture = TestBed.createComponent(DashboardComponent);
    fixture.detectChanges();
    expect(certificates).toHaveBeenCalledWith('', false);
    expect(fixture.nativeElement.textContent).toContain('fleet-wide, includes expired');
    expect(fixture.componentInstance.certificateCount).toBe(3);
    fixture.destroy();
    certificates.mockReturnValue(throwError(() => new Error('unavailable')));
    const failed = TestBed.createComponent(DashboardComponent);
    failed.detectChanges();
    expect(failed.componentInstance.certificateCount).toBeNull();
    expect(failed.nativeElement.querySelector('[role=alert]').textContent).toContain('unavailable');
    failed.destroy();
  });

  it('updates crypto indicators for the cluster and ignores a stale response', () => {
    const api = TestBed.inject(ApiService);
    vi.spyOn(api, 'getDashboardStats').mockReturnValue(of({ license_breakdown: {} } as unknown as DashboardStats));
    const slow = new Subject<CryptoSummary>();
    const summaries = vi.spyOn(api, 'getCryptoSummary').mockReturnValueOnce(slow).mockReturnValue(of({
      total: 2, quantum_vulnerable: 1, quantum_reduced: 0, pqc: 1, hybrid: 0, unknown: 0,
      primitives: [{ primitive: 'signature', count: 2 }],
    }));
    const fixture = TestBed.createComponent(DashboardComponent);
    fixture.detectChanges();
    fixture.componentInstance.setCluster('prod');
    slow.next({ total: 99, quantum_vulnerable: 99, quantum_reduced: 0, pqc: 0, hybrid: 0, unknown: 0, primitives: [] });
    fixture.detectChanges();
    expect(summaries).toHaveBeenLastCalledWith({ cluster: 'prod' });
    expect(fixture.componentInstance.cryptoSummary?.quantum_vulnerable).toBe(1);
    expect(fixture.componentInstance.primitiveBars).toEqual([{ label: 'signature', value: 2, color: 'var(--accent)' }]);
    const metrics = fixture.nativeElement.querySelectorAll('.crypto-metric');
    expect(metrics.length).toBe(5);
    expect(metrics[0].textContent).toContain('1');
    expect(metrics[0].textContent).toContain('Quantum-vulnerable public-key');
    expect(fixture.nativeElement.textContent).toContain('Counts describe declarations, not projects');
    expect(fixture.nativeElement.textContent).toContain('do not establish safety');
    fixture.destroy();
  });

  it('distinguishes an empty primitive list from an unavailable summary', () => {
    const api = TestBed.inject(ApiService);
    vi.spyOn(api, 'getDashboardStats').mockReturnValue(of({ license_breakdown: {} } as unknown as DashboardStats));
    const summaries = vi.spyOn(api, 'getCryptoSummary').mockReturnValue(of({
      total: 0, quantum_vulnerable: 0, quantum_reduced: 0, pqc: 0, hybrid: 0, unknown: 0, primitives: [],
    }));
    const fixture = TestBed.createComponent(DashboardComponent);
    fixture.detectChanges();
    expect(fixture.nativeElement.textContent).toContain('No algorithm primitives declared');
    fixture.destroy();

    summaries.mockReturnValue(throwError(() => new Error('unavailable')));
    const failed = TestBed.createComponent(DashboardComponent);
    failed.detectChanges();
    expect(failed.nativeElement.querySelector('.crypto-overview [role=alert]').textContent).toContain('unavailable');
    expect(failed.nativeElement.querySelectorAll('.crypto-metric').length).toBe(0);
    failed.destroy();
  });

  it('shows overdue SLA KPI card when overdue or due-soon findings exist', () => {
    const api = TestBed.inject(ApiService);
    vi.spyOn(api, 'getDashboardStats').mockReturnValue(of({
      total_sboms: 1, total_packages: 10, total_vulnerabilities: 3, effective_vulnerabilities: 3,
      suppressed_by_vex: 0, critical_vulns: 1, high_vulns: 2, medium_vulns: 0, low_vulns: 0,
      exempted_packages: 0, total_vex_statements: 0, license_breakdown: {},
      overdue_count: 2, due_within_7d_count: 1,
    } as unknown as DashboardStats));
    const fixture = TestBed.createComponent(DashboardComponent);
    fixture.detectChanges();
    const link = fixture.nativeElement.querySelector('a.kpi-card.warn[href]') as HTMLAnchorElement;
    expect(link).toBeTruthy();
    expect(link.getAttribute('href')).toContain('/vulnerabilities?status=overdue');
    expect(link.textContent).toContain('2');
    expect(link.textContent).toContain('1 due in 7d');
  });

  it('distinguishes unloaded and disabled KEV catalogues from zero KEV findings', () => {
    const api = TestBed.inject(ApiService);
    vi.spyOn(api, 'getDashboardStats').mockReturnValue(of({
      license_breakdown: {}, kev_count: 0,
    } as unknown as DashboardStats));
    const kevStatus = vi.spyOn(api, 'getKevStatus').mockReturnValue(of({
      enabled: true, state: 'missing', sources: [{ source: 'cisa', state: 'missing', entry_count: 0 }],
    }));

    const missing = TestBed.createComponent(DashboardComponent);
    missing.detectChanges();
    const missingCard = missing.nativeElement.querySelector('a.kpi-card[href*="kev=true"]') as HTMLElement;
    expect(missingCard.textContent).toContain('—');
    expect(missingCard.textContent).toContain('Catalogue not loaded');
    missing.destroy();

    kevStatus.mockReturnValue(of({
      enabled: false, state: 'disabled', sources: [{ source: 'cisa', state: 'disabled', entry_count: 0, last_result: 'skipped' }],
    }));
    const disabled = TestBed.createComponent(DashboardComponent);
    disabled.detectChanges();
    const disabledCard = disabled.nativeElement.querySelector('a.kpi-card[href*="kev=true"]') as HTMLElement;
    expect(disabledCard.textContent).toContain('—');
    expect(disabledCard.textContent).toContain('Sync disabled');
    disabled.destroy();

    kevStatus.mockReturnValue(of({
      enabled: true, state: 'ok', sources: [{ source: 'cisa', state: 'ok', entry_count: 1825, last_result: 'loaded' }],
    }));
    const loaded = TestBed.createComponent(DashboardComponent);
    loaded.detectChanges();
    const loadedCard = loaded.nativeElement.querySelector('a.kpi-card[href*="kev=true"]') as HTMLElement;
    expect(loadedCard.querySelector('.kpi-value')?.textContent?.trim()).toBe('0');
    expect(loadedCard.textContent).not.toContain('Catalogue not loaded');
    loaded.destroy();
  });
});
