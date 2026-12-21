import { Component, OnInit, ChangeDetectionStrategy, ChangeDetectorRef } from '@angular/core';
import { CommonModule } from '@angular/common';
import { ActivatedRoute, RouterLink } from '@angular/router';
import { ApiService } from '../../core/api.service';
import { PackageDetailResponse, PackageScorecardResponse } from '../../core/api.models';

export type ScorecardLevel = 'good' | 'fair' | 'poor';

/** Colour band of a Scorecard score, as in #61: above 7, 4 to 7, below 4. */
export function scorecardLevel(score: number): ScorecardLevel {
  if (score > 7) return 'good';
  if (score >= 4) return 'fair';
  return 'poor';
}

/** "owner/repo" as Scorecard identifies it; only GitHub repositories are mapped. */
function githubPath(repo: string): string {
  return 'github.com/' + repo;
}

@Component({
  selector: 'app-package-detail',
  standalone: true,
  imports: [CommonModule, RouterLink],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <div class="detail-page">
      <div class="breadcrumb">
        <a routerLink="/package-search" class="back-link">← Package Search</a>
      </div>

      <h1>{{ packageName }}</h1>
      <p class="subtitle" *ngIf="data">
        Used in <strong>{{ data.total_projects }}</strong>
        {{ data.total_projects === 1 ? 'project' : 'projects' }}
      </p>

      <section class="scorecard" *ngIf="scorecard && scorecard.status !== 'not-applicable'" aria-labelledby="scorecard-title">
        <div class="scorecard-head">
          <h2 id="scorecard-title">OpenSSF Scorecard</h2>
          <span *ngIf="scorecard.status === 'ok'"
                class="score-badge" [ngClass]="'score-' + level(scorecard.score)"
                [attr.aria-label]="'Scorecard ' + scorecard.score.toFixed(1) + ' out of 10'">
            {{ scorecard.score | number: '1.1-1' }} / 10
          </span>
        </div>

        <ng-container [ngSwitch]="scorecard.status">
          <p class="scorecard-meta" *ngSwitchCase="'ok'">
            <a [href]="'https://' + repoPath()" target="_blank" rel="noopener noreferrer">{{ scorecard.repo }}</a>
            · scored {{ scorecard.date }}
            · <a [href]="viewerUrl()" target="_blank" rel="noopener noreferrer">full report</a>
          </p>
          <p class="scorecard-meta" *ngSwitchCase="'not-found'">
            No Scorecard is published for
            <a [href]="'https://' + repoPath()" target="_blank" rel="noopener noreferrer">{{ scorecard.repo }}</a>.
          </p>
          <p class="scorecard-meta" *ngSwitchCase="'not-fetched'">
            The Scorecard of {{ scorecard.repo }} has not been fetched yet; the CVE refresher fetches it on its next run.
          </p>
        </ng-container>

        <ng-container *ngIf="scorecard.status === 'ok' && scorecard.checks.length > 0">
          <button type="button" class="checks-toggle" (click)="showChecks = !showChecks"
                  [attr.aria-expanded]="showChecks" aria-controls="scorecard-checks">
            {{ showChecks ? 'Hide' : 'Show' }} {{ scorecard.checks.length }} checks
          </button>
          <div class="checks" id="scorecard-checks" *ngIf="showChecks">
            <div class="check-row" *ngFor="let check of scorecard.checks">
              <span class="check-name">{{ check.name }}</span>
              <span class="check-score" [ngClass]="check.score < 0 ? 'score-unknown' : 'score-' + level(check.score)"
                    [attr.title]="check.score < 0 ? 'Scorecard could not decide this check' : null">
                {{ check.score < 0 ? '?' : check.score }}
              </span>
              <span class="check-reason">{{ check.reason }}</span>
            </div>
          </div>
        </ng-container>
      </section>

      <div class="loading" *ngIf="loading">Loading projects...</div>

      <div class="projects-table" *ngIf="data && data.projects.length > 0">
        <div class="table-header">
          <span class="col-project">Project</span>
          <span class="col-version">Version</span>
        </div>
        <div class="table-row" *ngFor="let proj of data.projects">
          <a [routerLink]="['/sboms', proj.sbom_id]" class="col-project project-link">{{ proj.project_name }}</a>
          <span class="col-version version-mono">{{ proj.version }}</span>
        </div>
      </div>

      <div class="empty-state" *ngIf="data && data.projects.length === 0">
        <p>No projects found using this package.</p>
      </div>

      <div class="pagination" *ngIf="data && data.total_projects > data.page_size">
        <button (click)="goToPage(currentPage - 1)" [disabled]="currentPage <= 1">← Previous</button>
        <span>Page {{ currentPage }} of {{ totalPages }}</span>
        <button (click)="goToPage(currentPage + 1)" [disabled]="currentPage >= totalPages">Next →</button>
      </div>
    </div>
  `,
  styles: [`
    .detail-page { padding: 32px; max-width: 900px; margin: 0 auto; }
    .breadcrumb { margin-bottom: 16px; }
    .back-link {
      color: var(--accent);
      text-decoration: none;
      font-size: 0.85rem;
    }
    .back-link:hover { text-decoration: underline; }

    h1 {
      font-size: 1.4rem;
      font-weight: 700;
      color: var(--text);
      margin: 0 0 4px;
      word-break: break-all;
      font-family: monospace;
    }
    .subtitle { color: var(--text-secondary); font-size: 0.85rem; margin: 0 0 24px; }

    .scorecard {
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 14px 16px;
      margin: 0 0 24px;
      background: var(--surface);
    }
    .scorecard-head { display: flex; align-items: center; gap: 12px; }
    .scorecard h2 { font-size: 0.95rem; font-weight: 600; margin: 0; color: var(--text); }
    .scorecard-meta { margin: 6px 0 0; font-size: 0.8rem; color: var(--text-secondary); }
    .scorecard-meta a { color: var(--accent); text-decoration: none; }
    .scorecard-meta a:hover { text-decoration: underline; }
    .score-badge {
      font-size: 0.8rem;
      font-weight: 700;
      padding: 2px 8px;
      border-radius: 10px;
      border: 1px solid currentColor;
    }
    .score-good { color: var(--status-success); background: var(--status-success-bg); }
    .score-fair { color: var(--status-warning); background: var(--status-warning-bg); }
    .score-poor { color: var(--status-error); background: var(--status-error-bg); }
    .score-unknown { color: var(--text-muted); background: var(--surface-alt); }
    .checks-toggle {
      margin-top: 10px;
      padding: 4px 10px;
      border: 1px solid var(--border);
      border-radius: 4px;
      background: var(--surface);
      color: var(--accent);
      font-size: 0.78rem;
      cursor: pointer;
    }
    .checks-toggle:hover { border-color: var(--accent); }
    .checks { margin-top: 10px; border-top: 1px solid var(--border); }
    .check-row {
      display: grid;
      grid-template-columns: 180px 40px 1fr;
      gap: 12px;
      align-items: baseline;
      padding: 6px 0;
      border-bottom: 1px solid var(--border);
      font-size: 0.8rem;
    }
    .check-name { font-weight: 500; color: var(--text); }
    .check-score { text-align: center; font-weight: 700; border-radius: 4px; padding: 1px 0; }
    .check-reason { color: var(--text-secondary); overflow-wrap: anywhere; }
    @media (max-width: 600px) {
      .check-row { grid-template-columns: 1fr 40px; row-gap: 4px; }
      .check-reason { grid-column: 1 / -1; }
    }

    .projects-table {
      border: 1px solid var(--border);
      border-radius: 8px;
      overflow: hidden;
    }
    .table-header {
      display: flex;
      padding: 10px 16px;
      background: var(--table-header-bg, #f8f9fa);
      font-size: 0.75rem;
      font-weight: 600;
      color: var(--text-secondary);
      text-transform: uppercase;
      letter-spacing: 0.5px;
    }
    .table-row {
      display: flex;
      padding: 10px 16px;
      border-top: 1px solid var(--border);
      align-items: center;
      font-size: 0.85rem;
    }
    .table-row:hover { background: var(--row-hover-bg, #f8f9fa); }

    .col-project { flex: 1; }
    .col-version { width: 180px; text-align: right; }

    .project-link {
      color: var(--accent);
      text-decoration: none;
      font-weight: 500;
    }
    .project-link:hover { text-decoration: underline; }
    .version-mono {
      font-family: monospace;
      font-size: 0.8rem;
      color: var(--text-muted);
    }

    .empty-state {
      text-align: center;
      padding: 48px 0;
      color: var(--text-muted);
      font-size: 0.9rem;
    }
    .loading {
      text-align: center;
      padding: 24px;
      color: var(--text-secondary);
      font-size: 0.85rem;
    }

    .pagination {
      display: flex;
      align-items: center;
      justify-content: center;
      gap: 16px;
      margin-top: 24px;
      font-size: 0.8rem;
      color: var(--text-secondary);
    }
    .pagination button {
      padding: 6px 12px;
      border: 1px solid var(--border);
      border-radius: 4px;
      background: var(--card-bg);
      color: var(--text);
      cursor: pointer;
      font-size: 0.8rem;
    }
    .pagination button:disabled { opacity: 0.4; cursor: not-allowed; }
    .pagination button:not(:disabled):hover { border-color: var(--accent); }
  `]
})
export class PackageDetailComponent implements OnInit {
  packageName = '';
  data: PackageDetailResponse | null = null;
  scorecard: PackageScorecardResponse | null = null;
  showChecks = false;
  loading = false;
  currentPage = 1;

  constructor(
    private readonly route: ActivatedRoute,
    private readonly api: ApiService,
    private readonly cdr: ChangeDetectorRef
  ) {}

  ngOnInit(): void {
    this.route.paramMap.subscribe(params => {
      this.packageName = decodeURIComponent(params.get('name') || '');
      this.currentPage = 1;
      this.loadData();
      this.loadScorecard();
    });
  }

  level(score: number): ScorecardLevel {
    return scorecardLevel(score);
  }

  repoPath(): string {
    return this.scorecard ? githubPath(this.scorecard.repo) : '';
  }

  viewerUrl(): string {
    return 'https://scorecard.dev/viewer/?uri=' + encodeURIComponent(this.repoPath());
  }

  private loadScorecard(): void {
    const name = this.packageName;
    this.scorecard = null;
    this.showChecks = false;
    this.cdr.markForCheck();
    if (!name) return;
    // The card is optional: a failed request leaves it out instead of
    // failing the page. A response for a package the route has since left
    // is dropped.
    this.api.getPackageScorecard(name).subscribe({
      next: (resp) => {
        if (name !== this.packageName) return;
        this.scorecard = resp;
        this.cdr.markForCheck();
      },
      error: () => {},
    });
  }

  get totalPages(): number {
    if (!this.data) return 1;
    return Math.ceil(this.data.total_projects / this.data.page_size);
  }

  goToPage(page: number): void {
    if (page < 1 || page > this.totalPages) return;
    this.currentPage = page;
    this.loadData();
  }

  private loadData(): void {
    if (!this.packageName) return;
    this.loading = true;
    this.cdr.markForCheck();

    this.api.getPackageDetail(this.packageName, this.currentPage, 50).subscribe({
      next: (resp) => {
        this.data = resp;
        this.loading = false;
        this.cdr.markForCheck();
      },
      error: () => {
        this.loading = false;
        this.cdr.markForCheck();
      }
    });
  }
}

