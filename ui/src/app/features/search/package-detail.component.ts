import { Component, OnDestroy, OnInit, ChangeDetectionStrategy, ChangeDetectorRef } from '@angular/core';
import { CommonModule } from '@angular/common';
import { FormsModule } from '@angular/forms';
import { ActivatedRoute, RouterLink } from '@angular/router';
import { Subscription } from 'rxjs';
import { ApiService } from '../../core/api.service';
import { BlastRadiusResponse } from '../../core/api.models';

@Component({
  selector: 'app-package-detail',
  standalone: true,
  imports: [CommonModule, FormsModule, RouterLink],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <div class="page">
      <a routerLink="/package-search" class="back">← Package Search</a>

      <div class="head">
        <div>
          <h1>{{ packageName }}</h1>
          <p class="sub" *ngIf="data">
            Affects <strong>{{ data.total_affected_projects }}</strong>
            {{ data.total_affected_projects === 1 ? 'project' : 'projects' }}
            across <strong>{{ data.total_affected_sboms }}</strong>
            {{ data.total_affected_sboms === 1 ? 'SBOM' : 'SBOMs' }}
          </p>
        </div>
        <a class="btn" *ngIf="data && data.total_affected_projects > 0" [href]="csvUrl" download>
          Export as CSV
        </a>
      </div>

      <form class="bar" (ngSubmit)="applyVersionFilter()">
        <label for="version-filter" class="sub">Version filter</label>
        <input
          id="version-filter"
          name="version"
          type="text"
          [(ngModel)]="versionInput"
          placeholder="e.g. <0.23.0, <=1.2.3, =2.0.0"
        />
        <button type="submit" class="btn primary">Apply</button>
        <button type="button" class="btn" *ngIf="appliedVersion" (click)="clearVersionFilter()">Clear</button>
      </form>

      <div class="err" *ngIf="errorMessage">{{ errorMessage }}</div>
      <div class="msg" *ngIf="loading">Loading blast radius...</div>

      <div class="grid" *ngIf="data && !loading">
        <div class="cards">
          <div class="card"><span class="val">{{ data.total_affected_projects }}</span><span class="lbl">Projects</span></div>
          <div class="card"><span class="val">{{ data.total_affected_sboms }}</span><span class="lbl">SBOMs</span></div>
          <div class="card"><span class="val c-crit">{{ data.severity_distribution.critical }}</span><span class="lbl">Critical</span></div>
          <div class="card"><span class="val c-high">{{ data.severity_distribution.high }}</span><span class="lbl">High</span></div>
          <div class="card"><span class="val c-med">{{ data.severity_distribution.medium }}</span><span class="lbl">Medium</span></div>
          <div class="card"><span class="val c-low">{{ data.severity_distribution.low }}</span><span class="lbl">Low</span></div>
        </div>

        <div class="card radar" aria-label="Blast radius depth rings">
          <svg viewBox="0 0 220 220" class="radar-svg" role="img" aria-label="Concentric dependency depth summary">
            <circle cx="110" cy="110" r="96" class="r-trans" />
            <circle cx="110" cy="110" r="62" class="r-dir" />
            <circle cx="110" cy="110" r="30" class="r-core" />
            <text x="110" y="106" text-anchor="middle" class="r-num">{{ data.total_affected_projects }}</text>
            <text x="110" y="120" text-anchor="middle" class="r-sub">projects</text>
          </svg>
          <div class="legend">
            <div><span class="dot d-root"></span>Root: {{ scopeCount('root') }}</div>
            <div><span class="dot d-dir"></span>Direct: {{ scopeCount('direct') }}</div>
            <div><span class="dot d-trans"></span>Transitive: {{ scopeCount('transitive') }}</div>
            <div *ngIf="scopeCount('unknown') > 0"><span class="dot d-unk"></span>Unknown: {{ scopeCount('unknown') }}</div>
          </div>
        </div>
      </div>

      <section class="vulns" *ngIf="data && data.known_vulnerabilities.length > 0">
        <h2>Known Vulnerabilities ({{ data.known_vulnerabilities.length }})</h2>
        <div class="pills">
          <span class="pill" *ngFor="let v of data.known_vulnerabilities" [attr.data-sev]="v.severity.toLowerCase()">
            <span class="mono">{{ v.id }}</span>
            <span class="sev">{{ v.severity }}</span>
            <span class="muted mono" *ngIf="v.fixed_in">fixed in {{ v.fixed_in }}</span>
          </span>
        </div>
      </section>

      <div class="tbl" *ngIf="data && data.projects.length > 0">
        <div class="th">
          <span class="c-proj">Project</span>
          <span class="c-scope">Scope</span>
          <span class="c-ver">Version</span>
        </div>
        <div class="tr" *ngFor="let proj of data.projects">
          <a [routerLink]="['/sboms', proj.sbom_id]" class="c-proj project-link">{{ proj.project_name }}</a>
          <span class="c-scope">
            <span class="badge" [attr.data-scope]="proj.dependency_scope">{{ proj.dependency_scope }}</span>
          </span>
          <span class="c-ver muted mono">{{ proj.version }}</span>
        </div>
      </div>

      <div class="msg" *ngIf="data && !loading && data.projects.length === 0">
        No projects match this package{{ appliedVersion ? ' and version filter' : '' }}.
      </div>

      <div class="pager" *ngIf="data && data.total_affected_projects > data.page_size">
        <button class="btn" (click)="goToPage(currentPage - 1)" [disabled]="currentPage <= 1">← Previous</button>
        <span>Page {{ currentPage }} of {{ totalPages }}</span>
        <button class="btn" (click)="goToPage(currentPage + 1)" [disabled]="currentPage >= totalPages">Next →</button>
      </div>
    </div>
  `,
  styles: [`
    .page{padding:24px 16px;max-width:960px;margin:0 auto}
    .back{display:inline-block;margin-bottom:12px;font-size:.85rem}
    .head,.bar,.pager,.pills{display:flex;align-items:center;gap:8px;flex-wrap:wrap}
    .head{justify-content:space-between;align-items:flex-start;margin-bottom:14px}
    .bar,.grid,.vulns{margin-bottom:16px}
    .pager{justify-content:center;margin-top:18px;font-size:.8rem;color:var(--text-secondary)}
    h1{font:700 1.35rem monospace;color:var(--text);margin:0 0 4px;word-break:break-all}
    h2{font-size:.95rem;font-weight:600;color:var(--text);margin:0 0 8px}
    .sub,.lbl,.th,.legend,.msg{color:var(--text-secondary)}
    .sub{font-size:.84rem;margin:0}
    .mono{font-family:monospace}
    .muted{color:var(--text-muted);font-size:.78rem}
    .btn,.bar input{padding:6px 12px;border:1px solid var(--border);border-radius:var(--radius);background:var(--surface);color:var(--text);font-size:.82rem}
    .btn{cursor:pointer;white-space:nowrap}
    .btn:hover:not(:disabled){border-color:var(--accent);color:var(--accent)}
    .btn.primary{background:var(--accent);border-color:var(--accent);color:#fff}
    .btn:disabled{opacity:.4;cursor:not-allowed}
    .bar input{flex:1;min-width:180px;max-width:280px;font-family:monospace}
    .err{padding:10px 12px;border-radius:var(--radius);border:1px solid var(--severity-critical);background:var(--severity-critical-bg);color:var(--severity-critical);font-size:.83rem;margin-bottom:14px}
    .msg{text-align:center;padding:28px 0;font-size:.86rem}
    .grid{display:grid;grid-template-columns:1fr auto;gap:12px}
    .cards{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:8px}
    .card,.tbl{border:1px solid var(--border);border-radius:6px;background:var(--surface)}
    .card{padding:12px;display:flex;flex-direction:column;gap:2px}
    .val{font-size:1.35rem;font-weight:700;color:var(--text)}
    .lbl,.th{font-size:.72rem;text-transform:uppercase}
    .c-crit,.pill[data-sev=critical] .sev{color:var(--severity-critical)}
    .c-high,.pill[data-sev=high] .sev{color:var(--severity-high)}
    .c-med,.pill[data-sev=medium] .sev{color:var(--severity-medium)}
    .c-low,.pill[data-sev=low] .sev{color:var(--severity-low)}
    .radar{flex-direction:row;align-items:center;gap:12px}
    .radar-svg{width:116px;height:116px;flex-shrink:0}
    .r-trans{fill:var(--severity-high-bg);stroke:var(--severity-high);stroke-width:1.5}
    .r-dir{fill:var(--severity-critical-bg);stroke:var(--severity-critical);stroke-width:1.5}
    .r-core{fill:var(--accent)}
    .r-num,.r-sub{fill:#fff;font-size:9px}
    .r-num{font-size:18px;font-weight:700}
    .legend{display:flex;flex-direction:column;gap:4px;font-size:.8rem;white-space:nowrap}
    .dot{display:inline-block;width:8px;height:8px;border-radius:50%;margin-right:6px;background:var(--text-muted)}
    .d-root{background:var(--accent)}.d-dir{background:var(--severity-critical)}.d-trans{background:var(--severity-high)}
    .pill,.badge{display:inline-flex;align-items:center;gap:5px;padding:2px 8px;border-radius:999px;font-size:.74rem}
    .pill{border:1px solid var(--border);background:var(--surface)}
    .sev,.badge{font-weight:600;color:var(--text-secondary)}
    .tbl{overflow:hidden}
    .th,.tr{display:flex;align-items:center;gap:10px;padding:10px 12px}
    .th,.badge,.tr:hover{background:var(--surface-alt)}
    .th{font-weight:600}
    .tr{border-top:1px solid var(--border);font-size:.85rem}
    .c-proj{flex:1;min-width:0;overflow-wrap:anywhere}
    .c-scope{width:96px;text-align:center;flex-shrink:0}
    .c-ver{width:130px;text-align:right;flex-shrink:0;overflow-wrap:anywhere}
    .project-link{font-weight:500}
    .badge[data-scope=direct]{background:var(--severity-critical-bg);color:var(--severity-critical)}
    .badge[data-scope=transitive]{background:var(--severity-high-bg);color:var(--severity-high)}
    .badge[data-scope=root]{background:var(--status-info-bg);color:var(--accent)}
    @media(max-width:720px){.grid{grid-template-columns:1fr}}
    @media(max-width:560px){.th{display:none}.tr{flex-wrap:wrap;gap:4px 8px}.c-proj{flex:1 0 100%}.c-scope,.c-ver{width:auto;text-align:left}.cards{grid-template-columns:repeat(2,minmax(0,1fr))}}
  `]
})
export class PackageDetailComponent implements OnInit, OnDestroy {
  packageName = '';
  versionInput = '';
  appliedVersion = '';
  data: BlastRadiusResponse | null = null;
  loading = false;
  errorMessage = '';
  currentPage = 1;

  private routeSub?: Subscription;
  private requestSub?: Subscription;

  constructor(
    private readonly route: ActivatedRoute,
    private readonly api: ApiService,
    private readonly cdr: ChangeDetectorRef
  ) {}

  ngOnInit(): void {
    this.routeSub = this.route.paramMap.subscribe(params => {
      this.packageName = decodeURIComponent(params.get('name') || '');
      this.loadData('', 1);
    });
  }

  ngOnDestroy(): void {
    this.routeSub?.unsubscribe();
    this.requestSub?.unsubscribe();
  }

  get totalPages(): number {
    if (!this.data) return 1;
    return Math.ceil(this.data.total_affected_projects / this.data.page_size);
  }

  get csvUrl(): string {
    return this.api.blastRadiusReportUrl(this.packageName, this.appliedVersion);
  }

  scopeCount(scope: string): number {
    return this.data?.scope_distribution?.[scope] ?? 0;
  }

  applyVersionFilter(): void {
    this.loadData(this.versionInput.trim(), 1);
  }

  clearVersionFilter(): void {
    this.versionInput = '';
    this.loadData('', 1);
  }

  goToPage(page: number): void {
    if (page < 1 || page > this.totalPages) return;
    this.loadData(this.appliedVersion, page);
  }

  private loadData(requestedVersion: string, requestedPage: number): void {
    if (!this.packageName) return;
    this.requestSub?.unsubscribe();
    this.loading = true;
    this.errorMessage = '';
    this.cdr.markForCheck();

    this.requestSub = this.api.getBlastRadius(this.packageName, requestedVersion, requestedPage, 50).subscribe({
      next: (resp) => {
        this.data = resp;
        this.appliedVersion = requestedVersion;
        this.currentPage = requestedPage;
        this.loading = false;
        this.cdr.markForCheck();
      },
      error: (err) => {
        this.loading = false;
        this.errorMessage = err?.error?.error || err?.message || 'Failed to load blast radius data.';
        this.cdr.markForCheck();
      }
    });
  }
}
