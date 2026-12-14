import { ChangeDetectorRef, Component, DestroyRef, OnInit, inject } from '@angular/core';
import { takeUntilDestroyed } from '@angular/core/rxjs-interop';
import {
  Router, RouterOutlet, RouterLink, RouterLinkActive,
  NavigationStart, NavigationEnd, NavigationCancel, NavigationError,
} from '@angular/router';
import { CommonModule } from '@angular/common';
import { SiteConfigService } from './core/site-config.service';
import { ClusterService } from './core/cluster.service';
import { LoadingService } from './core/loading.service';
import { GlobalSearchComponent } from './shared/global-search/global-search.component';
import { LoadingBarComponent } from './shared/loading-bar/loading-bar.component';

const CHUNK_RETRY_KEY = 'bomhort-chunk-retry';

export function shouldRetryChunkNavigation(error: unknown, url: string, storage: Storage): boolean {
  const message = error instanceof Error ? error.message : String(error);
  if (!/failed to fetch dynamically imported module|importing a module script failed|error loading dynamically imported module/i.test(message)) return false;
  if (storage.getItem(CHUNK_RETRY_KEY) === url) return false;
  storage.setItem(CHUNK_RETRY_KEY, url);
  return true;
}

@Component({
  selector: 'app-root',
  standalone: true,
  imports: [CommonModule, RouterOutlet, RouterLink, RouterLinkActive, GlobalSearchComponent, LoadingBarComponent],
  template: `
    <nav class="navbar">
      <a class="brand" routerLink="/">
        <img [src]="siteConfig.logoFor(dark)" [alt]="siteConfig.brandLogoAlt" class="brand-logo">
        {{ siteConfig.brandName }}
      </a>
      <div class="nav-links">
        <a routerLink="/" routerLinkActive="active" [routerLinkActiveOptions]="{exact: true}">Dashboard</a>
        <a routerLink="/fleet" routerLinkActive="active" *ngIf="hasFleet">Fleet</a>
        <a routerLink="/projects" routerLinkActive="active">Projects</a>
        <a routerLink="/cryptography" routerLinkActive="active">Cryptography</a>
        <a routerLink="/sboms" routerLinkActive="active">SBOMs</a>
        <a routerLink="/vulnerabilities" routerLinkActive="active">Vulnerabilities</a>
        <a routerLink="/cve-impact" routerLinkActive="active">CVE Impact</a>
        <a routerLink="/licenses" routerLinkActive="active">Licenses</a>
        <a routerLink="/license-compliance" routerLinkActive="active">Compliance</a>
        <a routerLink="/dependencies" routerLinkActive="active">Dependencies</a>
        <a routerLink="/package-search" routerLinkActive="active">Pkg Search</a>
        <a routerLink="/version-skew" routerLinkActive="active">Version Skew</a>
      </div>
      <app-global-search></app-global-search>
      @if (clusterService.showPicker()) {
        <select
          class="cluster-select"
          aria-label="Filter by cluster"
          [value]="clusterService.selectedCluster()"
          (change)="onClusterChange($any($event.target).value)"
        >
          <option value="" [selected]="clusterService.selectedCluster() === ''">All clusters</option>
          @for (c of clusterService.clusters(); track c) {
            <option [value]="c" [selected]="c === clusterService.selectedCluster()">{{ c }}</option>
          }
        </select>
      }
      <button class="theme-toggle" (click)="toggleTheme()" [title]="dark ? 'Light mode' : 'Dark mode'">
        {{ dark ? '☀' : '☾' }}
      </button>
    </nav>
    <app-loading-bar />
    <div *ngIf="navigationErrorUrl" class="navigation-error" role="alert">
      Could not open this page. <a [href]="navigationErrorUrl">Reload and try again</a>.
    </div>
    <main class="content">
      <router-outlet />
    </main>
  `,
  styles: [`
    :host { display: flex; flex-direction: column; height: 100vh; }
    .navbar {
      display: flex;
      align-items: center;
      padding: 0 20px;
      height: 48px;
      background: var(--nav-bg);
      color: var(--nav-fg, #fff);
      gap: 28px;
      flex-shrink: 0;
      border-bottom: 1px solid var(--nav-border, transparent);
    }
    .brand {
      color: var(--nav-brand);
      text-decoration: none;
      font-size: 0.95rem;
      font-weight: 700;
      letter-spacing: -0.02em;
      display: flex;
      align-items: center;
      gap: 8px;
    }
    .brand-logo {
      /* Fixed height, free width: the mascot is portrait, a configured
         wordmark (brandLogo) is usually landscape. */
      height: 28px;
      width: auto;
      max-width: 180px;
      object-fit: contain;
    }
    .nav-links { display: flex; gap: 2px; flex: 1; min-width: 0; overflow-x: auto; }
    .nav-links a {
      color: var(--nav-link);
      text-decoration: none;
      padding: 6px 10px;
      border-radius: 3px;
      font-size: 0.8rem;
      font-weight: 500;
      transition: color 0.15s, background 0.15s;
      white-space: nowrap; flex-shrink: 0;
    }
    .nav-links a:hover { color: var(--nav-link-hover); background: var(--nav-link-hover-bg, rgba(255,255,255,0.08)); }
    .nav-links a.active { color: var(--nav-link-active, #fff); background: var(--nav-link-active-bg); }
    .theme-toggle {
      background: none;
      border: 1px solid var(--nav-control-border, rgba(255,255,255,0.15));
      color: var(--nav-link, #d0d0d0);
      width: 32px;
      height: 32px;
      border-radius: 4px;
      cursor: pointer;
      font-size: 1rem;
      display: flex;
      align-items: center;
      justify-content: center;
      transition: background 0.15s, color 0.15s;
      flex-shrink: 0;
    }
    .theme-toggle:hover { background: var(--nav-link-hover-bg, rgba(255,255,255,0.1)); color: var(--nav-link-hover); }
    .cluster-select {
      background: var(--nav-bg);
      color: var(--nav-link, #d0d0d0);
      border: 1px solid var(--nav-control-border, rgba(255,255,255,0.15));
      border-radius: 4px;
      height: 32px;
      padding: 0 8px;
      font-size: 0.78rem;
      font-family: inherit;
      max-width: 160px;
      flex-shrink: 0;
      cursor: pointer;
    }
    .cluster-select:hover { border-color: var(--nav-link-hover, #fff); color: var(--nav-link-hover, #fff); }
    .cluster-select option { background: var(--surface); color: var(--text); }
    .content { flex: 1; overflow: auto; background: var(--bg); }
    .navigation-error { padding: 10px 20px; color: var(--text); background: var(--severity-critical-bg); font-size: 0.85rem; }
    .navigation-error a { color: var(--accent); font-weight: 600; }
    @media (max-width: 1000px) {
      app-global-search { display: none; }
    }
  `],
})
export class App implements OnInit {
  dark = false;
  navigationErrorUrl = '';

  /**
   * Whether this instance has any deployment (cluster) semantics at all.
   *
   * The Fleet view answers "where does this workload run?" — a question a
   * catalogue instance (a foundation publishing SBOMs for its projects) can
   * never answer, because nothing runs anywhere. Such an instance reports a
   * single cluster with an empty name, and the Fleet tab would be a dead link
   * onto an unnamed root node.
   *
   * Derived from the data rather than configured, so the same image serves
   * both modes and the tab appears by itself as soon as the first cluster
   * label is ingested. Defaults to hidden: showing it only once the data
   * justifies it is better than flashing a tab that then disappears.
   */
  get hasFleet(): boolean {
    return this.clusterService.hasFleet();
  }

  private readonly router = inject(Router);
  private readonly loading = inject(LoadingService);
  private readonly destroyRef = inject(DestroyRef);
  private readonly cdr = inject(ChangeDetectorRef);
  readonly clusterService = inject(ClusterService);

  constructor(readonly siteConfig: SiteConfigService) {}

  ngOnInit(): void {
    this.trackNavigation();


    const saved = localStorage.getItem('bomhort-theme');
    if (saved === 'dark' || (!saved && window.matchMedia('(prefers-color-scheme: dark)').matches)) {
      this.dark = true;
      document.documentElement.setAttribute('data-theme', 'dark');
    }

    this.clusterService.load();
  }

  onClusterChange(cluster: string): void {
    this.clusterService.selectCluster(cluster);
    void this.router.navigate([], {
      queryParams: { cluster: cluster || null },
      queryParamsHandling: 'merge',
      replaceUrl: true,
    });
  }

  /**
   * Routes are lazy-loaded, so a navigation can wait on a chunk download
   * before any API request starts. Count it as loading too.
   */
  private trackNavigation(): void {
    let navigating = false;
    this.router.events.pipe(takeUntilDestroyed(this.destroyRef)).subscribe((event) => {
      if (event instanceof NavigationStart && !navigating) {
        navigating = true;
        this.navigationErrorUrl = '';
        this.cdr.markForCheck();
        this.loading.begin();
      } else if (
        (event instanceof NavigationEnd || event instanceof NavigationCancel || event instanceof NavigationError)
        && navigating
      ) {
        navigating = false;
        this.loading.end();
      }
      if (event instanceof NavigationEnd && sessionStorage.getItem(CHUNK_RETRY_KEY) === event.urlAfterRedirects) {
        sessionStorage.removeItem(CHUNK_RETRY_KEY);
      }
      if (event instanceof NavigationError) {
        this.navigationErrorUrl = event.url;
        this.cdr.markForCheck();
        if (shouldRetryChunkNavigation(event.error, event.url, sessionStorage)) {
          window.location.assign(event.url);
        }
      }
    });
  }

  toggleTheme(): void {
    this.dark = !this.dark;
    if (this.dark) {
      document.documentElement.setAttribute('data-theme', 'dark');
      localStorage.setItem('bomhort-theme', 'dark');
    } else {
      document.documentElement.removeAttribute('data-theme');
      localStorage.setItem('bomhort-theme', 'light');
    }
  }
}
