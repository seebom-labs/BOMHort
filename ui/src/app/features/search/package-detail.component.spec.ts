import { TestBed } from '@angular/core/testing';
import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting, TestRequest } from '@angular/common/http/testing';
import { ActivatedRoute, convertToParamMap, ParamMap, provideRouter } from '@angular/router';
import { BehaviorSubject } from 'rxjs';
import { PackageDetailComponent, scorecardLevel } from './package-detail.component';
import { PackageDetailResponse, PackageScorecardResponse } from '../../core/api.models';

const MODULE = 'github.com/gorilla/websocket';

function detail(name = MODULE): PackageDetailResponse {
  return { package_name: name, total_projects: 1, page: 1, page_size: 50, projects: [{ project_name: 'caddy', version: 'v1.5.3', sbom_id: 'sbom-1' }] };
}

function scorecard(over: Partial<PackageScorecardResponse> = {}): PackageScorecardResponse {
  return {
    package_name: MODULE,
    status: 'ok',
    repo: 'gorilla/websocket',
    score: 3.9,
    date: '2026-08-24',
    source: 'depsdev',
    scorecard_version: 'v5.5.1',
    fetched_at: '2026-12-07T10:30:00Z',
    checks: [
      { name: 'Code-Review', score: 2, reason: 'Found 6/27 approved changesets' },
      { name: 'Branch-Protection', score: -1, reason: 'internal error' },
      { name: 'Security-Policy', score: 10, reason: 'security policy file detected' },
    ],
    ...over,
  };
}

describe('scorecardLevel', () => {
  it('uses the bands of #61: above 7, 4 to 7, below 4', () => {
    expect(scorecardLevel(10)).toBe('good');
    expect(scorecardLevel(7.1)).toBe('good');
    expect(scorecardLevel(7)).toBe('fair');
    expect(scorecardLevel(4)).toBe('fair');
    expect(scorecardLevel(3.9)).toBe('poor');
    expect(scorecardLevel(0)).toBe('poor');
  });
});

describe('PackageDetailComponent Scorecard', () => {
  let http: HttpTestingController;
  let params: BehaviorSubject<ParamMap>;

  beforeEach(async () => {
    params = new BehaviorSubject(convertToParamMap({ name: encodeURIComponent(MODULE) }));
    await TestBed.configureTestingModule({
      imports: [PackageDetailComponent],
      providers: [
        provideHttpClient(),
        provideHttpClientTesting(),
        provideRouter([]),
        { provide: ActivatedRoute, useValue: { paramMap: params } },
      ],
    }).compileComponents();
    http = TestBed.inject(HttpTestingController);
  });

  afterEach(() => http.verify());

  const isDetail = (r: { url: string }) => r.url.endsWith('/packages/detail');
  const isScorecard = (r: { url: string }) => r.url.endsWith('/packages/scorecard');

  function render(body: PackageScorecardResponse | null, fail = false) {
    const fixture = TestBed.createComponent(PackageDetailComponent);
    fixture.detectChanges();
    http.expectOne(isDetail).flush(detail());
    const req: TestRequest = http.expectOne(isScorecard);
    expect(req.request.params.get('name')).toBe(MODULE);
    if (fail) {
      req.flush('boom', { status: 500, statusText: 'Server Error' });
    } else {
      req.flush(body);
    }
    fixture.detectChanges();
    return { fixture, el: fixture.nativeElement as HTMLElement };
  }

  it('shows the score with its colour band and links to the repository and report', () => {
    const { el } = render(scorecard());
    const badge = el.querySelector('.score-badge')!;
    expect(badge.textContent?.trim()).toBe('3.9 / 10');
    expect(badge.classList).toContain('score-poor');
    expect(badge.getAttribute('aria-label')).toBe('Scorecard 3.9 out of 10');
    const links = Array.from(el.querySelectorAll('.scorecard-meta a')).map((a) => a.getAttribute('href'));
    expect(links).toEqual([
      'https://github.com/gorilla/websocket',
      'https://scorecard.dev/viewer/?uri=github.com%2Fgorilla%2Fwebsocket',
    ]);
    expect(el.querySelector('.scorecard-meta')?.textContent).toContain('scored 2026-08-24');
  });

  it('lists the checks on demand, with "?" for an inconclusive one', () => {
    const { fixture, el } = render(scorecard());
    expect(el.querySelector('.checks')).toBeNull();
    const toggle = el.querySelector('.checks-toggle') as HTMLButtonElement;
    expect(toggle.textContent?.trim()).toBe('Show 3 checks');
    expect(toggle.getAttribute('aria-expanded')).toBe('false');

    toggle.click();
    fixture.detectChanges();
    expect(toggle.getAttribute('aria-expanded')).toBe('true');
    const scores = Array.from(el.querySelectorAll('.check-score')).map((s) => s.textContent?.trim());
    expect(scores).toEqual(['2', '?', '10']);
    const classes = Array.from(el.querySelectorAll('.check-score')).map((s) => s.className);
    expect(classes[0]).toContain('score-poor');
    expect(classes[1]).toContain('score-unknown');
    expect(classes[2]).toContain('score-good');
  });

  it('says when no Scorecard is published', () => {
    const { el } = render(scorecard({ status: 'not-found', score: 0, date: '', checks: [] }));
    expect(el.querySelector('.score-badge')).toBeNull();
    expect(el.querySelector('.scorecard-meta')?.textContent).toContain('No Scorecard is published for');
    expect(el.querySelector('.checks-toggle')).toBeNull();
  });

  it('says when the Scorecard has not been fetched yet', () => {
    const { el } = render(scorecard({ status: 'not-fetched', score: 0, date: '', fetched_at: '', checks: [] }));
    expect(el.querySelector('.scorecard-meta')?.textContent).toContain('has not been fetched yet');
  });

  it('shows nothing for a package without a GitHub repository', () => {
    const { el } = render(scorecard({ status: 'not-applicable', repo: '', score: 0, checks: [] }));
    expect(el.querySelector('.scorecard')).toBeNull();
  });

  it('keeps the page when the Scorecard request fails', () => {
    const { el } = render(null, true);
    expect(el.querySelector('.scorecard')).toBeNull();
    expect(el.querySelector('.project-link')?.textContent).toContain('caddy');
  });

  it('drops the answer for a package the route has left', () => {
    const fixture = TestBed.createComponent(PackageDetailComponent);
    fixture.detectChanges();
    http.expectOne(isDetail).flush(detail());
    const stale = http.expectOne(isScorecard);

    params.next(convertToParamMap({ name: 'lodash' }));
    fixture.detectChanges();
    http.expectOne(isDetail).flush(detail('lodash'));
    const current = http.expectOne(isScorecard);

    current.flush(scorecard({ package_name: 'lodash', status: 'not-applicable', repo: '', checks: [] }));
    stale.flush(scorecard());
    fixture.detectChanges();
    expect((fixture.nativeElement as HTMLElement).querySelector('.scorecard')).toBeNull();
    expect(fixture.componentInstance.scorecard?.package_name).toBe('lodash');
  });
});
