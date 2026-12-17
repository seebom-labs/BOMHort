import { TestBed } from '@angular/core/testing';
import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { provideRouter } from '@angular/router';
import { LotteryFactorComponent } from './lottery-factor.component';
import { LotteryFactorItem, LotteryFactorResponse } from '../../core/api.models';

function item(over: Partial<LotteryFactorItem> = {}): LotteryFactorItem {
  return {
    package_name: 'github.com/example/critical-lib',
    repo_url: 'https://github.com/example/critical-lib',
    lottery_factor: 1,
    active_maintainers: 1,
    top_contributor_pct: 95.2,
    last_commit: '2025-08-14',
    used_by_projects: 23,
    risk_flags: ['bus_factor_1', 'stale'],
    ...over,
  };
}

function response(items: LotteryFactorItem[]): LotteryFactorResponse {
  return {
    at_risk_packages: items,
    summary: {
      total_packages_analyzed: 1500,
      lottery_factor_1: 45,
      lottery_factor_2: 120,
      archived_dependencies: 8,
      stale_dependencies: 34,
    },
  };
}

describe('LotteryFactorComponent', () => {
  let http: HttpTestingController;

  beforeEach(async () => {
    await TestBed.configureTestingModule({
      imports: [LotteryFactorComponent],
      providers: [provideHttpClient(), provideHttpClientTesting(), provideRouter([])],
    }).compileComponents();
    http = TestBed.inject(HttpTestingController);
  });

  afterEach(() => http.verify());

  const isLottery = (r: { url: string }) => r.url.endsWith('/stats/lottery-factor');

  function renderWith(body: LotteryFactorResponse | null) {
    const fixture = TestBed.createComponent(LotteryFactorComponent);
    fixture.detectChanges();
    http.expectOne(isLottery).flush(body);
    fixture.detectChanges();
    return fixture;
  }

  it('should show loading initially', () => {
    const fixture = TestBed.createComponent(LotteryFactorComponent);
    expect(fixture.componentInstance.loading).toBe(true);
    fixture.detectChanges();
    expect((fixture.nativeElement as HTMLElement).querySelector('.loading')?.textContent).toContain('Loading');
    http.expectOne(isLottery).flush(response([]));
  });

  it('asks for factor 2 by lottery factor by default', () => {
    const fixture = TestBed.createComponent(LotteryFactorComponent);
    fixture.detectChanges();
    const req = http.expectOne(isLottery);
    expect(req.request.params.get('threshold')).toBe('2');
    expect(req.request.params.get('sort_by')).toBe('lottery_factor');
    req.flush(response([]));
  });

  it('renders rows with the factor class and risk flags', () => {
    const fixture = renderWith(response([item()]));
    const el = fixture.nativeElement as HTMLElement;
    expect(el.textContent).toContain('github.com/example/critical-lib');
    expect(el.querySelector('.factor-1')).not.toBeNull();
    expect(el.textContent).toContain('bus_factor_1');
    expect(el.textContent).toContain('23');
    expect(el.querySelector('.summary-card .big-number')?.textContent).toContain('1,500');
  });

  it('renders the empty state when nothing is at risk', () => {
    const fixture = renderWith(response([]));
    expect((fixture.nativeElement as HTMLElement).textContent).toContain('No dependencies at or below');
    expect(fixture.componentInstance.loading).toBe(false);
  });

  it('shows an error state with retry when the request fails', () => {
    const fixture = TestBed.createComponent(LotteryFactorComponent);
    fixture.detectChanges();
    http.expectOne(isLottery).flush('boom', { status: 500, statusText: 'Server Error' });
    fixture.detectChanges();
    expect(fixture.componentInstance.error).toBe(true);
    expect((fixture.nativeElement as HTMLElement).querySelector('.error-state')).not.toBeNull();
  });

  it('reloads with the new threshold and sort', () => {
    const fixture = renderWith(response([]));
    const cmp = fixture.componentInstance;
    cmp.onThresholdChange(1);
    let req = http.expectOne(isLottery);
    expect(req.request.params.get('threshold')).toBe('1');
    req.flush(response([]));
    fixture.detectChanges();

    cmp.toggleSort('used_by_projects');
    req = http.expectOne(isLottery);
    expect(req.request.params.get('sort_by')).toBe('used_by_projects');
    req.flush(response([]));
  });
});
