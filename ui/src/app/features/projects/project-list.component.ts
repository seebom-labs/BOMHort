import { Component, OnInit, OnDestroy, ChangeDetectionStrategy, ChangeDetectorRef } from '@angular/core';
import { CommonModule } from '@angular/common';
import { FormsModule } from '@angular/forms';
import { ScrollingModule } from '@angular/cdk/scrolling';
import { RouterModule, ActivatedRoute, Router } from '@angular/router';
import { Subject, Subscription } from 'rxjs';
import { debounceTime, distinctUntilChanged, takeUntil } from 'rxjs/operators';
import { ApiService } from '../../core/api.service';
import { ClusterService } from '../../core/cluster.service';
import { ProjectListItem, TagListItem } from '../../core/api.models';
import { ORIGIN_FILTERS, Origin } from '../../shared/origin-dimension';

@Component({
  selector: 'app-project-list',
  standalone: true,
  imports: [CommonModule, FormsModule, ScrollingModule, RouterModule],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <div class="project-list">
      <div class="list-header">
        <h1>Projects</h1>
        <span class="result-count" *ngIf="total > 0">
          {{ projects.length | number }} of {{ total | number }} projects
          <span *ngIf="searchTerm" class="search-hint">matching "{{ searchTerm }}"</span>
          <span *ngIf="activeTag" class="search-hint">in {{ activeTag }}</span>
          <span *ngIf="activeCluster" class="search-hint">in cluster {{ activeCluster }}</span>
        </span>
      </div>

      <!--
        Grouping filter. Rendered only when the instance actually tags its
        SBOMs: a deployment that groups nothing gets no control at all rather
        than an empty dropdown implying a feature that does not apply to it.
        The tags themselves come from the data, so this works for any grouping
        scheme without a UI change.
      -->
      <div class="tag-bar" *ngIf="tags.length > 0">
        <button
          class="tag-chip"
          [class.selected]="!activeTag"
          (click)="selectTag('')"
        >All</button>
        <button
          *ngFor="let t of tags; trackBy: trackByTag"
          class="tag-chip"
          [class.selected]="activeTag === t.tag"
          [class.is-project]="t.is_project"
          [title]="t.project_count + ' projects, ' + t.sbom_count + ' SBOMs' + (t.is_project ? ' — also a project' : '')"
          (click)="selectTag(t.tag)"
        >
          {{ t.tag }}
          <span class="tag-count">{{ t.project_count | number }}</span>
        </button>
      </div>

      <!-- Origin filter chips (#455) -->
      <div class="tag-bar origin-bar">
        <button
          *ngFor="let f of originFilters"
          type="button"
          class="tag-chip origin-chip"
          [class.selected]="activeOrigin === f.value"
          (click)="selectOrigin(f.value)"
        >{{ f.label }}</button>
      </div>

      <!--
        When the active tag is itself a project (#398), say so and offer the
        way up: "subprojects of podman" is a different mental model from
        "projects tagged podman", and the parent's own page is one click away.
      -->
      <div class="parent-banner" *ngIf="activeTagIsProject">
        Sub-projects of
        <a [routerLink]="['/projects', activeTag]" class="parent-link">{{ activeTag }}</a>
        <span class="parent-hint">— open the parent for its own SBOMs and aggregated view</span>
      </div>

      <div class="cluster-banner" *ngIf="activeCluster">
        Cluster <strong>{{ activeCluster }}</strong>
        <button type="button" class="cluster-clear" (click)="clearCluster()" title="Show all clusters">✕ clear</button>
      </div>

      <div class="search-bar">
        <input
          type="text"
          [(ngModel)]="searchTerm"
          (ngModelChange)="onSearchChange($event)"
          placeholder="Search projects…"
          class="search-input"
        />
        <span class="search-loading" *ngIf="loading">⏳</span>
        <button *ngIf="searchTerm && !loading" class="clear-btn" (click)="clearSearch()">✕</button>
      </div>

      <cdk-virtual-scroll-viewport itemSize="64" class="viewport" (scrolledIndexChange)="onScroll()">
        <div *cdkVirtualFor="let project of projects; trackBy: trackByProject" class="project-row">
          <!--
            The row opens the project page (#398), not a substring search of
            the SBOM list: "kubernetes" is one project with eleven versions,
            and a search for the word returned 1 368 documents.
          -->
          <a [routerLink]="['/projects', project.project_name]" class="project-link">
            <div class="project-info">
              <span class="name">{{ project.project_name }}</span>
              <span class="meta">
                {{ project.sbom_count }} {{ project.sbom_count === 1 ? 'document' : 'documents' }}
                <!--
                  A project's groupings, shown inline. Only tags other than the
                  active filter are listed: repeating the tag every row was
                  filtered by adds noise without information. Tags that are
                  parent projects are marked so the reader can tell "belongs to
                  podman" from "is in the sandbox tier" at a glance.
                -->
                <span
                  class="tag-badge"
                  *ngFor="let t of otherTags(project)"
                  [class.parent]="isProjectTag(t)"
                  [title]="isProjectTag(t) ? 'Sub-project of ' + t : 'Grouping: ' + t"
                >{{ isProjectTag(t) ? '↑ ' : '' }}{{ t }}</span>
              </span>
            </div>
            <div class="project-stats">
              <span class="stat packages" title="Distinct components across all versions">{{ project.package_count | number }} packages</span>
              <span class="stat vulns" [class.has-vulns]="project.vuln_count > 0" title="Distinct findings across all versions">
                {{ project.vuln_count | number }} vulns
              </span>
              <span class="date">{{ project.latest_ingested | date:'mediumDate' }}</span>
            </div>
          </a>
        </div>
      </cdk-virtual-scroll-viewport>

      <div *ngIf="!loading && total > 0 && projects.length < total" class="load-more">
        <button (click)="loadMore()" class="load-more-btn">
          Load more ({{ projects.length | number }} / {{ total | number }})
        </button>
      </div>

      <div *ngIf="!loading && total === 0 && searchTerm" class="empty-search">
        No projects matching "{{ searchTerm }}"<span *ngIf="activeTag"> in {{ activeTag }}</span><span *ngIf="activeCluster"> in cluster {{ activeCluster }}</span>
      </div>

      <!--
        A tag filter that matches nothing is named explicitly: without it the
        generic "ingest SBOMs" message would suggest the instance is empty
        when it is merely filtered.
      -->
      <div *ngIf="!loading && total === 0 && !searchTerm && (activeTag || activeCluster)" class="empty-search">
        No projects<span *ngIf="activeTag"> in {{ activeTag }}</span><span *ngIf="activeCluster"> in cluster {{ activeCluster }}</span>
      </div>

      <div *ngIf="!loading && total === 0 && !searchTerm && !activeTag && !activeCluster" class="empty-state">
        No projects found. Ingest SBOMs to see projects here.
      </div>
    </div>
  `,
  styles: [`
    .project-list { padding: 24px; height: 100%; display: flex; flex-direction: column; }
    .list-header { display: flex; align-items: baseline; gap: 12px; margin-bottom: 12px; }
    h1 { margin: 0; font-size: 1.1rem; font-weight: 700; letter-spacing: -0.02em; }
    .result-count { font-size: 0.75rem; color: var(--text-muted); }
    .search-hint { font-style: italic; }

    .search-bar { position: relative; margin-bottom: 12px; }
    .tag-bar { display: flex; flex-wrap: wrap; gap: 6px; margin-bottom: 12px; }
    .tag-chip {
      display: inline-flex; align-items: center; gap: 6px;
      padding: 4px 10px; font-size: 0.72rem; font-family: inherit;
      background: var(--surface); color: var(--text-secondary);
      border: 1px solid var(--border); border-radius: 12px;
      cursor: pointer; transition: all 0.15s;
    }
    .tag-chip:hover { border-color: var(--accent); color: var(--accent); }
    .tag-chip.selected {
      background: var(--status-info-bg); color: var(--accent-hover);
      border-color: var(--accent); font-weight: 600;
    }
    .origin-chip.selected {
      background: rgba(147, 51, 234, 0.12); color: #a855f7;
      border-color: #a855f7;
    }
    .tag-count { font-size: 0.65rem; opacity: 0.7; }
    .tag-chip.is-project { border-style: dashed; }
    .parent-banner, .cluster-banner {
      display: flex; align-items: baseline; gap: 6px; flex-wrap: wrap;
      margin: -4px 0 12px; padding: 8px 12px; font-size: 0.78rem;
      background: var(--status-info-bg); border: 1px solid var(--accent);
      border-radius: 4px; color: var(--text-secondary);
    }
    .parent-link { font-weight: 700; color: var(--accent-hover); text-decoration: none; }
    .parent-link:hover { text-decoration: underline; }
    .parent-hint { color: var(--text-muted); }
    .cluster-clear {
      margin-left: auto; background: none; border: none; padding: 0;
      color: var(--text-muted); font-size: 0.72rem; font-family: inherit; cursor: pointer;
    }
    .cluster-clear:hover { color: var(--text); }
    .tag-badge {
      display: inline-block; margin-left: 6px; padding: 1px 6px;
      background: var(--surface-alt); color: var(--text-secondary);
      border: 1px solid var(--border); border-radius: 2px;
      font-size: 0.65rem; font-weight: 500;
    }
    .tag-badge.parent { border-style: dashed; color: var(--accent-hover); }
    .search-input {
      width: 100%; padding: 8px 36px 8px 12px; font-size: 0.82rem;
      border: 1px solid var(--border); border-radius: 4px;
      background: var(--surface); color: var(--text);
      font-family: inherit; outline: none; transition: border-color 0.15s;
      box-sizing: border-box;
    }
    .search-input::placeholder { color: var(--text-muted); }
    .search-input:focus { border-color: var(--accent); }
    .search-loading {
      position: absolute; right: 10px; top: 50%; transform: translateY(-50%);
      font-size: 0.8rem; line-height: 1;
    }
    .clear-btn {
      position: absolute; right: 8px; top: 50%; transform: translateY(-50%);
      background: none; border: none; color: var(--text-muted); cursor: pointer;
      font-size: 0.8rem; padding: 4px; line-height: 1;
    }
    .clear-btn:hover { color: var(--text); }

    .viewport { flex: 1; min-height: 400px; }
    .project-row { height: 60px; display: flex; align-items: center; border-bottom: 1px solid var(--border); }
    .project-link {
      display: flex; align-items: center; justify-content: space-between;
      width: 100%; padding: 0 16px; text-decoration: none; color: inherit;
      transition: background 0.1s; height: 100%;
    }
    .project-link:hover { background: var(--surface-alt); }
    .project-info { display: flex; flex-direction: column; gap: 2px; flex: 1; min-width: 0; }
    .name {
      font-weight: 600; font-size: 0.85rem;
      overflow: hidden; text-overflow: ellipsis; white-space: nowrap;
    }
    .meta { font-size: 0.72rem; color: var(--text-muted); }
    .project-stats { display: flex; align-items: center; gap: 16px; flex-shrink: 0; }
    .stat { font-size: 0.8rem; color: var(--text-secondary); }
    .stat.vulns { width: 80px; }
    .has-vulns { color: var(--severity-critical); font-weight: 600; }
    .stat.packages { width: 120px; }
    .date { color: var(--text-muted); font-size: 0.72rem; width: 100px; text-align: right; }

    .load-more { padding: 12px; text-align: center; }
    .load-more-btn {
      padding: 8px 24px; background: var(--surface); border: 1px solid var(--border);
      border-radius: 4px; cursor: pointer; font-size: 0.8rem; font-family: inherit;
      color: var(--text-secondary); transition: all 0.15s;
    }
    .load-more-btn:hover { border-color: var(--accent); color: var(--accent); }

    .empty-search, .empty-state {
      padding: 32px; text-align: center; color: var(--text-muted); font-size: 0.85rem;
    }
  `],
})
export class ProjectListComponent implements OnInit, OnDestroy {
  projects: ProjectListItem[] = [];
  total = 0;
  searchTerm = '';
  loading = false;

  /**
   * Groupings this instance uses, from the API. Empty means "this deployment
   * does not group projects" and the filter bar is not rendered at all.
   */
  tags: TagListItem[] = [];
  /** Currently filtered grouping; '' = no grouping filter. */
  activeTag = '';
  /** Currently filtered origin; '' = no origin filter (#455). */
  activeOrigin: '' | Origin = '';
  /** Currently filtered cluster; '' = all clusters (#267). */
  activeCluster = '';
  readonly originFilters = ORIGIN_FILTERS;

  /**
   * The filter state the current rows were loaded with. Distinct from
   * activeTag/searchTerm, which track the *controls* — searchTerm in
   * particular moves ahead of the data via ngModel while typing.
   *
   * `null` means "nothing loaded yet", which is what makes the initial
   * navigation pass the guard below: on first load the URL's empty filter
   * would otherwise compare equal to the empty state and skip the fetch.
   */
  private loadedTag: string | null = null;
  private loadedSearch: string | null = null;
  private loadedOrigin: string | null = null;
  private loadedCluster: string | null = null;

  private page = 1;
  private readonly pageSize = 100;
  private listRequest: Subscription | null = null;
  private readonly searchSubject = new Subject<string>();
  private readonly destroy$ = new Subject<void>();

  constructor(
    private readonly api: ApiService,
    private readonly clusterService: ClusterService,
    private readonly cdr: ChangeDetectorRef,
    private readonly route: ActivatedRoute,
    private readonly router: Router,
  ) {}

  ngOnInit(): void {
    this.searchSubject.pipe(
      debounceTime(300),
      distinctUntilChanged(),
      takeUntil(this.destroy$),
    ).subscribe((term) => {
      // Only the URL is written here; the reload happens in the queryParams
      // subscription below, so there is exactly one path into loadProjects()
      // and typing cannot race a back-navigation.
      this.syncUrl(term, this.activeTag, this.activeOrigin, true);
    });

    // Tags load independently of the listing: a failure here must not hide
    // the projects themselves, so an error just leaves the filter bar off.
    this.api.getTags().pipe(takeUntil(this.destroy$)).subscribe({
      next: (tags) => {
        this.tags = tags;
        this.projectTags = new Set(tags.filter((t) => t.is_project).map((t) => t.tag));
        this.cdr.markForCheck();
      },
      error: () => {
        this.tags = [];
        this.projectTags = new Set();
        this.cdr.markForCheck();
      },
    });

    // The URL is the single source of truth for the filter state. That makes
    // a grouping shareable and bookmarkable ("send me all sandbox
    // applications" is a link, not a click path), makes browser back/forward
    // step through filters, and survives a reload. It also means deep links
    // like /projects?tag=sandbox-applications work as an entry point.
    this.route.queryParams.pipe(takeUntil(this.destroy$)).subscribe((params) => {
      const tag = params['tag'] ?? '';
      const search = params['search'] ?? '';
      const origin = params['origin'] ?? '';
      const cluster = this.clusterService.resolveCluster(params['cluster'] ?? null);

      // Compared against what was last *loaded*, not against searchTerm:
      // searchTerm is bound to the input via ngModel and already holds the
      // new value while the user types, so comparing it would make this
      // guard swallow the very reload the typing asked for.
      if (
        tag === this.loadedTag &&
        search === this.loadedSearch &&
        origin === this.loadedOrigin &&
        cluster === this.loadedCluster
      ) {
        return;
      }

      this.activeTag = tag;
      this.searchTerm = search;
      this.activeOrigin = origin as Origin;
      this.activeCluster = cluster;
      this.resetPaging();
      this.loadProjects(search);
    });

    this.clusterService.changes$.pipe(takeUntil(this.destroy$)).subscribe((cluster) => {
      if (cluster === this.loadedCluster) {
        return;
      }
      this.activeCluster = cluster;
      this.resetPaging();
      this.loadProjects(this.searchTerm);
    });
  }

  ngOnDestroy(): void {
    this.listRequest?.unsubscribe();
    this.destroy$.next();
    this.destroy$.complete();
  }

  onSearchChange(term: string): void {
    this.searchSubject.next(term.trim());
  }

  clearSearch(): void {
    this.searchTerm = '';
    this.searchSubject.next('');
  }

  /**
   * Switches the grouping filter. Clicking the active tag clears it, so the
   * chip doubles as its own off switch and there is no dead click.
   *
   * Writes the URL rather than the state directly — the queryParams
   * subscription applies it, so a chip click and a pasted link take the
   * identical code path.
   */
  selectTag(tag: string): void {
    this.syncUrl(this.searchTerm, this.activeTag === tag ? '' : tag, this.activeOrigin, false);
  }

  /**
   * Switches the origin filter (#455).
   */
  selectOrigin(origin: string): void {
    this.syncUrl(this.searchTerm, this.activeTag, this.activeOrigin === origin ? '' : (origin as Origin), false);
  }

  clearCluster(): void {
    this.clusterService.selectCluster('');
    this.syncUrl(this.searchTerm, this.activeTag, this.activeOrigin, false, '');
  }

  /**
   * Reflects the filter state in the URL.
   *
   * Empty values are written as `null` so Angular drops the parameter
   * entirely: an unfiltered list should be a clean /projects, not
   * /projects?tag=&search=.
   *
   * `replace` is passed in rather than derived: search typing replaces the
   * history entry, because otherwise a single back press would walk back one
   * character at a time. Choosing a grouping is a deliberate act and gets its
   * own entry, so back returns to the previous grouping.
   */
  private syncUrl(search: string, tag: string, origin: string, replace: boolean, cluster = this.activeCluster): void {
    this.router.navigate([], {
      relativeTo: this.route,
      queryParams: { tag: tag || null, origin: origin || null, search: search || null, cluster: cluster || null },
      queryParamsHandling: 'merge',
      replaceUrl: replace,
    });
  }

  /**
   * A project's groupings minus the one being filtered on, which every
   * visible row would otherwise repeat identically.
   */
  otherTags(project: ProjectListItem): string[] {
    return (project.tags ?? []).filter((t) => t !== this.activeTag);
  }

  /** Whether a tag is a parent project (#398), per GET /tags. */
  isProjectTag(tag: string): boolean {
    return this.projectTags.has(tag);
  }

  /** The active filter is a parent project — show the way up. */
  get activeTagIsProject(): boolean {
    return !!this.activeTag && this.projectTags.has(this.activeTag);
  }

  /** Names of tags that are also projects; kept as a Set for O(1) row lookups. */
  private projectTags = new Set<string>();

  loadMore(): void {
    this.page++;
    this.loadProjects(this.searchTerm, true);
  }

  onScroll(): void {}

  private resetPaging(): void {
    this.page = 1;
    this.projects = [];
  }

  private loadProjects(search: string, append = false): void {
    if (!append) {
      this.listRequest?.unsubscribe();
    }
    this.loading = true;
    this.loadedTag = this.activeTag;
    this.loadedSearch = search;
    this.loadedOrigin = this.activeOrigin;
    this.loadedCluster = this.activeCluster;
    this.cdr.markForCheck();

    this.listRequest = this.api.getProjects(this.page, this.pageSize, search, this.activeTag, this.activeOrigin, this.activeCluster).subscribe({
      next: (response) => {
        if (append) {
          this.projects = [...this.projects, ...response.data];
        } else {
          this.projects = response.data;
        }
        this.total = response.total;
        this.loading = false;
        this.cdr.markForCheck();
      },
      error: () => {
        this.loading = false;
        this.cdr.markForCheck();
      },
    });
  }

  trackByProject(_index: number, item: ProjectListItem): string {
    return item.project_name;
  }

  trackByTag(_index: number, item: TagListItem): string {
    return item.tag;
  }
}
