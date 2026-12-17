import { Routes } from '@angular/router';

export const routes: Routes = [
  {
    path: '',
    loadComponent: () =>
      import('./features/dashboard/dashboard.component').then((m) => m.DashboardComponent),
  },
  {
    path: 'fleet',
    loadComponent: () =>
      import('./features/fleet/fleet-view.component').then((m) => m.FleetViewComponent),
  },
  {
    path: 'projects',
    loadComponent: () =>
      import('./features/projects/project-list.component').then((m) => m.ProjectListComponent),
  },
  {
    path: 'cryptography',
    loadComponent: () =>
      import('./features/crypto/crypto-inventory.component').then((m) => m.CryptoInventoryComponent),
  },
  {
    // One project as a unit (#398). The name may contain "/" in the
    // org/project fallback shape; routerLink encodes it, and paramMap decodes.
    path: 'projects/:name',
    loadComponent: () =>
      import('./features/projects/project-detail.component').then((m) => m.ProjectDetailComponent),
  },
  {
    path: 'sboms',
    loadComponent: () =>
      import('./features/sbom-explorer/sbom-list.component').then((m) => m.SbomListComponent),
  },
  {
    path: 'sboms/:id',
    loadComponent: () =>
      import('./features/sbom-explorer/sbom-detail.component').then((m) => m.SbomDetailComponent),
  },
  {
    path: 'vulnerabilities',
    loadComponent: () =>
      import('./features/vulnerability/vulnerability-list.component').then(
        (m) => m.VulnerabilityListComponent
      ),
  },
  {
    path: 'cve-impact',
    loadComponent: () =>
      import('./features/search/cve-impact.component').then((m) => m.CVEImpactComponent),
  },
  {
    path: 'licenses',
    loadComponent: () =>
      import('./features/license-compliance/license-overview.component').then(
        (m) => m.LicenseOverviewComponent
      ),
  },
  {
    path: 'license-compliance',
    loadComponent: () =>
      import('./features/search/license-violations.component').then(
        (m) => m.LicenseViolationsComponent
      ),
  },
  {
    path: 'dependencies',
    loadComponent: () =>
      import('./features/search/dependency-stats.component').then(
        (m) => m.DependencyStatsComponent
      ),
  },
  {
    path: 'package-search',
    loadComponent: () =>
      import('./features/search/package-search.component').then(
        (m) => m.PackageSearchComponent
      ),
  },
  {
    path: 'package-search/:name',
    loadComponent: () =>
      import('./features/search/package-detail.component').then(
        (m) => m.PackageDetailComponent
      ),
  },
  {
    path: 'version-skew',
    loadComponent: () =>
      import('./features/search/version-skew.component').then(
        (m) => m.VersionSkewComponent
      ),
  },
  {
    path: 'archived-packages',
    loadComponent: () =>
      import('./features/archived-packages/archived-packages.component').then(
        (m) => m.ArchivedPackagesComponent
      ),
  },
  {
    path: 'search/lottery-factor',
    loadComponent: () =>
      import('./features/search/lottery-factor.component').then((m) => m.LotteryFactorComponent),
  },
  {
    path: 'search',
    loadComponent: () =>
      import('./features/search/global-search-results.component').then(
        (m) => m.GlobalSearchResultsComponent
      ),
  },
  { path: '**', redirectTo: '' },
];
