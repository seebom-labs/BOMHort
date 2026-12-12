import { Inject, Injectable, InjectionToken, Optional } from '@angular/core';
import { HttpClient, HttpParams } from '@angular/common/http';
import { Observable } from 'rxjs';
import { CryptoAgility, CryptoCoverage, CryptoDocument, CryptoHistoryRow, CryptoInventoryItem, CryptoLibraryItem, CryptoLibrarySummaryItem, CryptoPolicyResponse, CryptoProject, CryptoSummary } from './crypto.models';
import {
  OwnerFilter,
  VulnListFilter,
  DashboardStats,
  PaginatedResponse,
  SBOMListItem,
  SBOMDetail,
  SBOMLicenseBreakdownItem,
  VulnerabilityListItem,
  ReachabilitySummary,
  DependencyNode,
  LicenseComplianceItem,
  LicenseDiscrepancyItem,
  LicenseSourceItem,
  VEXStatementItem,
  ProjectLicenseViolation,
  ProjectLicenseViolationSummary,
  AffectedProject,
  DependencyStatsResponse,
  DependencySearchResponse,
  PackageDetailResponse,
  VersionSkewResponse,
  LicenseExceptionsFile,
  ArchivedPackageInfo,
  ArchivedRepoGroup,
  ProjectListItem,
  ProjectGroupItem,
  ProjectDetail,
  ProjectPackageItem,
  TagListItem,
  GlobalSearchResponse,
  ImageDetail,
  FleetCluster,
  ClusterListItem,
  ClusterStats,
  NamespaceListItem,
  NamespaceStats,
  QualityStatsResponse,
  RemediationPolicy,
  OriginItem,
  TrendQuery,
  TrendSeries,
  ProjectTrend,
  SbomListOptions,
  ClusterSbomOptions,
} from './api.models';

/** Base URL of the REST API; the app uses the nginx proxy at `/api/v1`, embedded elements point it elsewhere. */
export const API_BASE_URL = new InjectionToken<string>('API_BASE_URL');

/** Ownership filters (#459) as query params; empty values are omitted. */
function ownerParams(owner: OwnerFilter): HttpParams {
  let params = new HttpParams();
  for (const [k, v] of Object.entries(owner)) {
    if (v !== undefined && v !== null && v !== '') params = params.set(k, String(v));
  }
  return params;
}

/** Range and ownership params of the trend endpoints; empty values are omitted. */
function trendParams(range: TrendQuery, owner: OwnerFilter): HttpParams {
  let params = new HttpParams();
  for (const [k, v] of Object.entries(range)) {
    if (v) params = params.set(k, v);
  }
  for (const [k, v] of Object.entries(owner)) {
    if (v) params = params.set(k, v);
  }
  return params;
}

export type { CryptoAssetScope } from '@bomhort/api-client';
import type { CryptoAssetScope } from '@bomhort/api-client';

@Injectable({
  providedIn: 'root',
})
export class ApiService {
  private readonly baseUrl: string;

  constructor(
    private readonly http: HttpClient,
    @Optional() @Inject(API_BASE_URL) baseUrl: string | null,
  ) {
    this.baseUrl = (baseUrl ?? '/api/v1').replace(/\/$/, '');
  }

  getDashboardStats(owner: OwnerFilter = {}): Observable<DashboardStats> {
    return this.http.get<DashboardStats>(`${this.baseUrl}/stats/dashboard`, { params: ownerParams(owner) });
  }

  /** Findings, VEX suppressions and license violations per time bucket (#518). */
  getTrend(range: TrendQuery = {}, owner: OwnerFilter = {}): Observable<TrendSeries> {
    return this.http.get<TrendSeries>(`${this.baseUrl}/stats/trend`, { params: trendParams(range, owner) });
  }

  /** URL of the CSV export of getTrend. */
  trendReportUrl(range: TrendQuery = {}, owner: OwnerFilter = {}): string {
    return `${this.baseUrl}/stats/trend?${trendParams(range, owner).set('format', 'csv').toString()}`;
  }

  getQualityStats(): Observable<QualityStatsResponse> {
    return this.http.get<QualityStatsResponse>(`${this.baseUrl}/stats/quality`);
  }

  /**
   * SBOM list. `search` is a substring match on document name / source path;
   * `project` (#398) is the exact project identity and scopes the list to
   * one project's versions. They compose. `minQuality` filters by minimum quality score (#537).
   * `workloadKind`, `workloadName`, `workloadUID` filter by runtime workload identity (#458).
   */
  getSboms(options?: SbomListOptions): Observable<PaginatedResponse<SBOMListItem>>;
  getSboms(page?: number, pageSize?: number, search?: string, project?: string, minQuality?: number): Observable<PaginatedResponse<SBOMListItem>>;
  getSboms(page?: number, pageSize?: number, search?: string, project?: string, origin?: string, minQuality?: number): Observable<PaginatedResponse<SBOMListItem>>;
  getSboms(page?: number, pageSize?: number, search?: string, project?: string, origin?: string, minQuality?: number, digest?: string): Observable<PaginatedResponse<SBOMListItem>>;
  getSboms(page?: number, pageSize?: number, search?: string, project?: string, workloadKind?: string, workloadName?: string, workloadUID?: string, minQuality?: number): Observable<PaginatedResponse<SBOMListItem>>;
  getSboms(
    pageOrOptions: number | SbomListOptions = 1,
    pageSize = 50,
    search = '',
    project = '',
    originOrWorkloadKindOrMinQuality: string | number = '',
    maybeWorkloadNameOrMinQuality: string | number = '',
    maybeWorkloadUIDOrDigest = '',
    maybeMinQuality = 0,
  ): Observable<PaginatedResponse<SBOMListItem>> {
    if (typeof pageOrOptions === 'object' && pageOrOptions !== null) {
      const opts = pageOrOptions;
      let params = new HttpParams()
        .set('page', (opts.page ?? 1).toString())
        .set('page_size', (opts.pageSize ?? 50).toString());
      if (opts.search) params = params.set('search', opts.search);
      if (opts.project) params = params.set('project', opts.project);
      if (opts.cluster) params = params.set('cluster', opts.cluster);
      if (opts.origin) params = params.set('origin', opts.origin);
      if (opts.workloadKind) params = params.set('workload_kind', opts.workloadKind);
      if (opts.workloadName) params = params.set('workload_name', opts.workloadName);
      if (opts.workloadUID) params = params.set('workload_uid', opts.workloadUID);
      if (opts.minQuality && opts.minQuality > 0) params = params.set('min_quality', opts.minQuality.toString());
      if (opts.digest) params = params.set('digest', opts.digest);
      return this.http.get<PaginatedResponse<SBOMListItem>>(`${this.baseUrl}/sboms`, { params });
    }

    const page = typeof pageOrOptions === 'number' ? pageOrOptions : 1;
    let origin = '';
    let workloadKind = '';
    let workloadName = '';
    let workloadUID = '';
    let minQuality = 0;
    let digest = '';

    if (typeof originOrWorkloadKindOrMinQuality === 'number') {
      minQuality = originOrWorkloadKindOrMinQuality;
    } else if (typeof originOrWorkloadKindOrMinQuality === 'string' && originOrWorkloadKindOrMinQuality) {
      if (typeof maybeWorkloadNameOrMinQuality === 'number') {
        origin = originOrWorkloadKindOrMinQuality;
        minQuality = maybeWorkloadNameOrMinQuality;
        digest = maybeWorkloadUIDOrDigest;
      } else {
        workloadKind = originOrWorkloadKindOrMinQuality;
        workloadName = typeof maybeWorkloadNameOrMinQuality === 'string' ? maybeWorkloadNameOrMinQuality : '';
        workloadUID = maybeWorkloadUIDOrDigest;
        minQuality = maybeMinQuality;
      }
    }

    let params = new HttpParams()
      .set('page', page.toString())
      .set('page_size', pageSize.toString());
    if (search) {
      params = params.set('search', search);
    }
    if (project) {
      params = params.set('project', project);
    }
    if (origin) {
      params = params.set('origin', origin);
    }
    if (workloadKind) {
      params = params.set('workload_kind', workloadKind);
    }
    if (workloadName) {
      params = params.set('workload_name', workloadName);
    }
    if (workloadUID) {
      params = params.set('workload_uid', workloadUID);
    }
    if (minQuality > 0) {
      params = params.set('min_quality', minQuality.toString());
    }
    if (digest) {
      params = params.set('digest', digest);
    }
    return this.http.get<PaginatedResponse<SBOMListItem>>(`${this.baseUrl}/sboms`, { params });
  }

  getImage(digest: string, page = 1, pageSize = 50): Observable<ImageDetail> {
    let params = new HttpParams()
      .set('page', page.toString())
      .set('page_size', pageSize.toString());
    return this.http.get<ImageDetail>(`${this.baseUrl}/images/${encodeURIComponent(digest)}`, { params });
  }

  getSbomDetail(sbomId: string): Observable<SBOMDetail> {
    return this.http.get<SBOMDetail>(`${this.baseUrl}/sboms/${sbomId}/detail`);
  }

  getSbomDependencies(sbomId: string): Observable<DependencyNode[]> {
    return this.http.get<DependencyNode[]>(`${this.baseUrl}/sboms/${sbomId}/dependencies`);
  }

  getSbomVulnerabilities(sbomId: string, scope = '', reachability = ''): Observable<VulnerabilityListItem[]> {
    let params = new HttpParams();
    if (scope) params = params.set('scope', scope);
    if (reachability) params = params.set('reachability', reachability);
    return this.http.get<VulnerabilityListItem[]>(`${this.baseUrl}/sboms/${sbomId}/vulnerabilities`, {
      params: params.keys().length ? params : undefined,
    });
  }

  /** VEX statements affecting one SBOM (#350): scoped first, then global. */
  getSbomVex(sbomId: string): Observable<VEXStatementItem[]> {
    return this.http.get<VEXStatementItem[]>(`${this.baseUrl}/sboms/${sbomId}/vex`);
  }

  getSbomLicenses(sbomId: string): Observable<SBOMLicenseBreakdownItem[]> {
    return this.http.get<SBOMLicenseBreakdownItem[]>(`${this.baseUrl}/sboms/${sbomId}/licenses`);
  }

  /**
   * Paginated vulnerabilities. Every finding is returned with its VEX status
   * attached for display - there is no "effective only" mode.
   */
  /** scope: '' for all findings, or a DependencyScope to keep only one kind. */
  /**
   * URL of the CSV export of the vulnerability listing (#266): the same rows
   * as getVulnerabilities, streamed by the gateway as a file download.
   */
  vulnerabilityReportUrl(scope = '', owner: VulnListFilter = {}, reachability = ''): string {
    let params = ownerParams(owner).set('format', 'csv');
    if (scope) {
      params = params.set('scope', scope);
    }
    if (reachability) {
      params = params.set('reachability', reachability);
    }
    return `${this.baseUrl}/reports/vulnerabilities?${params.toString()}`;
  }

  getVulnerabilities(page = 1, pageSize = 50, scope = '', owner: VulnListFilter = {}, reachability = ''): Observable<PaginatedResponse<VulnerabilityListItem>> {
    let params = ownerParams(owner)
      .set('page', page.toString())
      .set('page_size', pageSize.toString());
    if (scope) {
      params = params.set('scope', scope);
    }
    if (reachability) {
      params = params.set('reachability', reachability);
    }
    return this.http.get<PaginatedResponse<VulnerabilityListItem>>(`${this.baseUrl}/vulnerabilities`, { params });
  }
  uploadEvidence(sbomId: string, evidenceJson: string | object, ref = ''): Observable<ReachabilitySummary> {
    const body = typeof evidenceJson === 'string' ? evidenceJson : JSON.stringify(evidenceJson);
    let params = new HttpParams();
    if (ref) params = params.set('ref', ref);
    return this.http.post<ReachabilitySummary>(`${this.baseUrl}/sboms/${encodeURIComponent(sbomId)}/evidence`, body, {
      headers: { 'Content-Type': 'application/json' },
      params: params.keys().length ? params : undefined,
    });
  }

  getAffectedProjectsByCVE(vulnId: string, owner: OwnerFilter = {}): Observable<AffectedProject[]> {
    return this.http.get<AffectedProject[]>(`${this.baseUrl}/vulnerabilities/${vulnId}/affected-projects`, { params: ownerParams(owner) });
  }

  /** Without `license` the items carry no affected_sboms; pass one id to get them. */
  getLicenseCompliance(license?: string): Observable<LicenseComplianceItem[]> {
    const params = license ? new HttpParams().set('license', license) : undefined;
    return this.http.get<LicenseComplianceItem[]>(`${this.baseUrl}/licenses/compliance`, { params });
  }

  getLicenseSources(): Observable<LicenseSourceItem[]> {
    return this.http.get<LicenseSourceItem[]>(`${this.baseUrl}/licenses/sources`);
  }

  getLicenseDiscrepancies(filter?: { sbom_id?: string; project?: string; cluster?: string; namespace?: string; search?: string; page?: number; page_size?: number }): Observable<PaginatedResponse<LicenseDiscrepancyItem>> {
    let params = new HttpParams();
    if (filter) {
      if (filter.sbom_id) params = params.set('sbom_id', filter.sbom_id);
      if (filter.project) params = params.set('project', filter.project);
      if (filter.cluster) params = params.set('cluster', filter.cluster);
      if (filter.namespace) params = params.set('namespace', filter.namespace);
      if (filter.search) params = params.set('search', filter.search);
      if (filter.page != null) params = params.set('page', filter.page.toString());
      if (filter.page_size != null) params = params.set('page_size', filter.page_size.toString());
    }
    return this.http.get<PaginatedResponse<LicenseDiscrepancyItem>>(`${this.baseUrl}/licenses/discrepancies`, { params });
  }

  getSbomNoticesUrl(id: string): string {
    return `${this.baseUrl}/sboms/${encodeURIComponent(id)}/notices`;
  }

  getProjectNoticesUrl(name: string, version?: string): string {
    let url = `${this.baseUrl}/projects/${encodeURIComponent(name)}/notices`;
    if (version) {
      url += `?version=${encodeURIComponent(version)}`;
    }
    return url;
  }

  getProjectsWithLicenseViolations(): Observable<ProjectLicenseViolation[]> {
    return this.http.get<ProjectLicenseViolation[]>(`${this.baseUrl}/projects/license-compliance`);
  }

  /** Same rows without the package lists; what the compliance page renders. */
  getProjectLicenseViolationSummaries(search = ''): Observable<ProjectLicenseViolationSummary[]> {
    let params = new HttpParams().set('summary', 'true');
    if (search) params = params.set('search', search);
    return this.http.get<ProjectLicenseViolationSummary[]>(`${this.baseUrl}/projects/license-compliance`, { params });
  }

  getDependencyStats(limit = 50): Observable<DependencyStatsResponse> {
    const params = new HttpParams().set('limit', limit.toString());
    return this.http.get<DependencyStatsResponse>(`${this.baseUrl}/stats/dependencies`, { params });
  }

  getVersionSkew(page = 1, pageSize = 50, search = ''): Observable<VersionSkewResponse> {
    let params = new HttpParams()
      .set('page', page.toString())
      .set('page_size', pageSize.toString());
    if (search) {
      params = params.set('search', search);
    }
    return this.http.get<VersionSkewResponse>(`${this.baseUrl}/stats/version-skew`, { params });
  }

  getVEXStatements(page = 1, pageSize = 50): Observable<PaginatedResponse<VEXStatementItem>> {
    const params = new HttpParams()
      .set('page', page.toString())
      .set('page_size', pageSize.toString());
    return this.http.get<PaginatedResponse<VEXStatementItem>>(`${this.baseUrl}/vex/statements`, { params });
  }

  getLicenseExceptions(): Observable<LicenseExceptionsFile> {
    return this.http.get<LicenseExceptionsFile>(`${this.baseUrl}/license-exceptions`);
  }

  getPrivateVulnerabilities(): Observable<any[]> {
    return this.http.get<any[]>(`${this.baseUrl}/private-vulnerabilities`);
  }

  getRemediationPolicy(): Observable<RemediationPolicy> {
    return this.http.get<RemediationPolicy>(`${this.baseUrl}/remediation-policy`);
  }

  getArchivedRepos(page = 1, pageSize = 20): Observable<PaginatedResponse<ArchivedRepoGroup>> {
    const params = new HttpParams().set('page', page.toString()).set('page_size', pageSize.toString());
    return this.http.get<PaginatedResponse<ArchivedRepoGroup>>(`${this.baseUrl}/packages/archived/repos`, { params });
  }

  getArchivedPackages(sbomId?: string): Observable<ArchivedPackageInfo[]> {
    const params = sbomId ? new HttpParams().set('sbom_id', sbomId) : undefined;
    return this.http.get<ArchivedPackageInfo[]>(`${this.baseUrl}/packages/archived`, { params });
  }

  searchPackages(query: string, page = 1, pageSize = 50): Observable<DependencySearchResponse> {
    let params = new HttpParams()
      .set('q', query)
      .set('page', page.toString())
      .set('page_size', pageSize.toString());
    return this.http.get<DependencySearchResponse>(`${this.baseUrl}/packages/search`, { params });
  }

  getPackageDetail(name: string, page = 1, pageSize = 50): Observable<PackageDetailResponse> {
    const params = new HttpParams()
      .set('name', name)
      .set('page', page.toString())
      .set('page_size', pageSize.toString());
    return this.http.get<PackageDetailResponse>(`${this.baseUrl}/packages/detail`, { params });
  }

  /**
   * Returns the download URL for a given SBOM.
   * The browser can navigate to this URL directly to trigger a file download.
   */
  getSbomDownloadUrl(sbomId: string): string {
    return `${this.baseUrl}/sboms/${sbomId}/download`;
  }

  getProjects(page = 1, pageSize = 50, search = '', tag = '', origin = ''): Observable<PaginatedResponse<ProjectListItem>> {
    let params = new HttpParams()
      .set('page', page.toString())
      .set('page_size', pageSize.toString());
    if (search) {
      params = params.set('search', search);
    }
    // A tag narrows which projects are listed; it never merges them, so the
    // response shape is unchanged and paging still counts projects.
    if (tag) {
      params = params.set('tag', tag);
    }
    if (origin) {
      params = params.set('origin', origin);
    }
    return this.http.get<PaginatedResponse<ProjectListItem>>(`${this.baseUrl}/projects`, { params });
  }

  /**
   * Projects grouped by their resolved parent (product), paged by group.
   * search matches the group or any member; tag restricts the members.
   */
  getProjectGroups(page = 1, pageSize = 50, search = '', tag = '', origin = ''): Observable<PaginatedResponse<ProjectGroupItem>> {
    let params = new HttpParams()
      .set('group_by', 'parent')
      .set('page', page.toString())
      .set('page_size', pageSize.toString());
    if (search) {
      params = params.set('search', search);
    }
    if (tag) {
      params = params.set('tag', tag);
    }
    if (origin) {
      params = params.set('origin', origin);
    }
    return this.http.get<PaginatedResponse<ProjectGroupItem>>(`${this.baseUrl}/projects`, { params });
  }
  /**
   * Grouping labels in use on this instance.
   *
   * Returns [] when nothing is tagged, which callers should treat as "this
   * deployment does not group projects" and hide the filter entirely rather
   * than showing an empty control.
   */
  getTags(): Observable<TagListItem[]> {
    return this.http.get<TagListItem[]>(`${this.baseUrl}/tags`);
  }

  /**
   * Origin values in use on this instance (#455).
   */
  getOrigins(): Observable<OriginItem[]> {
    return this.http.get<OriginItem[]>(`${this.baseUrl}/origins`);
  }

  // ── Project read model (#398) ──
  //
  // Names are percent-encoded because the org/project fallback shape
  // contains "/" — unencoded it would route to /projects/{org}/{project},
  // which is not a path the API has.

  getProjectDetail(name: string): Observable<ProjectDetail> {
    return this.http.get<ProjectDetail>(`${this.baseUrl}/projects/${encodeURIComponent(name)}`);
  }

  /** Findings, new, fixed and license violations per version of a project (#518). */
  getProjectTrend(name: string): Observable<ProjectTrend> {
    return this.http.get<ProjectTrend>(`${this.baseUrl}/projects/${encodeURIComponent(name)}/trend`);
  }

  /** URL of the CSV export of getProjectTrend. */
  projectTrendReportUrl(name: string): string {
    return `${this.baseUrl}/projects/${encodeURIComponent(name)}/trend?format=csv`;
  }

  getProjectCrypto(name: string, version: string, page = 1): Observable<CryptoProject> {
    let params = new HttpParams().set('page', page).set('page_size', 50);
    if (version) params = params.set('version', version);
    return this.http.get<CryptoProject>(`${this.baseUrl}/projects/${encodeURIComponent(name)}/crypto`, { params });
  }

  getProjectCryptoHistory(name: string, page = 1): Observable<PaginatedResponse<CryptoHistoryRow>> {
    const params = new HttpParams().set('page', page).set('page_size', 50);
    return this.http.get<PaginatedResponse<CryptoHistoryRow>>(`${this.baseUrl}/projects/${encodeURIComponent(name)}/crypto/history`, { params });
  }

  getDocumentCrypto(id: string, page = 1): Observable<CryptoDocument> {
    const params = new HttpParams().set('page', page).set('page_size', 50);
    return this.http.get<CryptoDocument>(`${this.baseUrl}/sboms/${encodeURIComponent(id)}/crypto`, { params });
  }

  getCryptoInventory(cryptoClass: string, historical: boolean, page = 1, project = '', scope: CryptoAssetScope = {}): Observable<PaginatedResponse<CryptoInventoryItem>> {
    let params = ownerParams(scope).set('page', page).set('page_size', 50);
    if (cryptoClass) params = params.set('class', cryptoClass);
    if (historical) params = params.set('historical', 'true');
    if (project) params = params.set('project', project);
    return this.http.get<PaginatedResponse<CryptoInventoryItem>>(`${this.baseUrl}/crypto/inventory`, { params });
  }

  getCryptoPolicy(cryptoClass: string, historical: boolean, page = 1, project = '', scope: CryptoAssetScope = {}): Observable<CryptoPolicyResponse> {
    let params = ownerParams(scope).set('page', page).set('page_size', 50);
    if (cryptoClass) params = params.set('class', cryptoClass);
    if (historical) params = params.set('historical', 'true');
    if (project) params = params.set('project', project);
    return this.http.get<CryptoPolicyResponse>(`${this.baseUrl}/crypto/policy`, { params });
  }

  getCryptoLibraries(project: string, version: string, historical: boolean, page = 1, cluster = '', tag = '', namespace = ''): Observable<PaginatedResponse<CryptoLibraryItem>> {
    let params = new HttpParams().set('page', page).set('page_size', 50);
    if (project) params = params.set('project', project);
    if (version) params = params.set('version', version);
    if (historical) params = params.set('historical', 'true');
    if (cluster) params = params.set('cluster', cluster);
    if (tag) params = params.set('tag', tag);
    if (namespace) params = params.set('namespace', namespace);
    return this.http.get<PaginatedResponse<CryptoLibraryItem>>(`${this.baseUrl}/crypto/libraries`, { params });
  }

  getCryptoLibrarySummary(project: string, version: string, historical: boolean, page = 1, cluster = '', tag = '', namespace = ''): Observable<PaginatedResponse<CryptoLibrarySummaryItem>> {
    let params = new HttpParams().set('page', page).set('page_size', 50);
    if (project) params = params.set('project', project);
    if (version) params = params.set('version', version);
    if (historical) params = params.set('historical', 'true');
    if (cluster) params = params.set('cluster', cluster);
    if (tag) params = params.set('tag', tag);
    if (namespace) params = params.set('namespace', namespace);
    return this.http.get<PaginatedResponse<CryptoLibrarySummaryItem>>(`${this.baseUrl}/crypto/libraries/summary`, { params });
  }

  getCryptoCoverage(historical: boolean, scope: Pick<OwnerFilter, 'project' | 'cluster' | 'namespace' | 'tag'> = {}): Observable<CryptoCoverage> {
    let params = ownerParams(scope);
    if (historical) params = params.set('historical', 'true');
    return this.http.get<CryptoCoverage>(`${this.baseUrl}/crypto/coverage`, { params });
  }

  getCryptoSummary(scope: Pick<OwnerFilter, 'project' | 'cluster' | 'namespace' | 'tag'> & { version?: string; historical?: boolean } = {}): Observable<CryptoSummary> {
    let params = ownerParams({ project: scope.project, cluster: scope.cluster, namespace: scope.namespace, tag: scope.tag });
    if (scope.version) params = params.set('version', scope.version);
    if (scope.historical) params = params.set('historical', 'true');
    return this.http.get<CryptoSummary>(`${this.baseUrl}/crypto/summary`, { params });
  }

  getCryptoAgility(scope: Pick<OwnerFilter, 'project' | 'cluster' | 'namespace' | 'tag'> & { version?: string; historical?: boolean } = {}): Observable<CryptoAgility> {
    let params = ownerParams({ project: scope.project, cluster: scope.cluster, namespace: scope.namespace, tag: scope.tag });
    if (scope.version) params = params.set('version', scope.version);
    if (scope.historical) params = params.set('historical', 'true');
    return this.http.get<CryptoAgility>(`${this.baseUrl}/crypto/agility`, { params });
  }

  getCryptoCertificates(project: string, historical: boolean, days = 90, page = 1, scope: Pick<OwnerFilter, 'cluster' | 'namespace' | 'tag'> = {}): Observable<PaginatedResponse<CryptoInventoryItem>> {
    let params = ownerParams(scope).set('expires_within', `${days}d`).set('page', page).set('page_size', 50);
    if (project) params = params.set('project', project);
    if (historical) params = params.set('historical', 'true');
    return this.http.get<PaginatedResponse<CryptoInventoryItem>>(`${this.baseUrl}/crypto/certificates`, { params });
  }

  cryptoInventoryReportUrl(cryptoClass: string, historical: boolean, project = '', scope: CryptoAssetScope = {}): string {
    let params = ownerParams(scope);
    if (cryptoClass) params = params.set('class', cryptoClass);
    if (historical) params = params.set('historical', 'true');
    if (project) params = params.set('project', project);
    const query = params.toString();
    return `${this.baseUrl}/reports/crypto-inventory${query ? '?' + query : ''}`;
  }

  cryptoPolicyReportUrl(cryptoClass: string, historical: boolean, project = '', scope: CryptoAssetScope = {}): string {
    let params = ownerParams(scope);
    if (cryptoClass) params = params.set('class', cryptoClass);
    if (historical) params = params.set('historical', 'true');
    if (project) params = params.set('project', project);
    const query = params.toString();
    return `${this.baseUrl}/reports/crypto-policy${query ? '?' + query : ''}`;
  }

  cryptoMigrationReportUrl(cryptoClass: string, historical: boolean, project = '', scope: CryptoAssetScope = {}): string {
    let params = ownerParams(scope);
    if (cryptoClass) params = params.set('class', cryptoClass);
    if (historical) params = params.set('historical', 'true');
    if (project) params = params.set('project', project);
    const query = params.toString();
    return `${this.baseUrl}/reports/crypto-migration${query ? '?' + query : ''}`;
  }

  getProjectSboms(name: string, page = 1, pageSize = 50): Observable<PaginatedResponse<SBOMListItem>> {
    const params = new HttpParams()
      .set('page', page.toString())
      .set('page_size', pageSize.toString());
    return this.http.get<PaginatedResponse<SBOMListItem>>(
      `${this.baseUrl}/projects/${encodeURIComponent(name)}/sboms`, { params });
  }

  /** One row per distinct (vuln_id, purl) across the project's SBOMs. */
  getProjectVulnerabilities(name: string, scope = ''): Observable<VulnerabilityListItem[]> {
    const params = scope ? new HttpParams().set('scope', scope) : undefined;
    return this.http.get<VulnerabilityListItem[]>(
      `${this.baseUrl}/projects/${encodeURIComponent(name)}/vulnerabilities`, { params });
  }

  getProjectPackages(
    name: string, page = 1, pageSize = 50, search = '',
  ): Observable<PaginatedResponse<ProjectPackageItem>> {
    let params = new HttpParams()
      .set('page', page.toString())
      .set('page_size', pageSize.toString());
    if (search) {
      params = params.set('search', search);
    }
    return this.http.get<PaginatedResponse<ProjectPackageItem>>(
      `${this.baseUrl}/projects/${encodeURIComponent(name)}/packages`, { params });
  }

  globalSearch(q: string, limit?: number): Observable<GlobalSearchResponse> {
    let params = new HttpParams().set('q', q);
    if (limit !== undefined) {
      params = params.set('limit', limit.toString());
    }
    return this.http.get<GlobalSearchResponse>(`${this.baseUrl}/search`, { params });
  }

  // ── Ownership dimensions (#131 cluster, #138 namespace, #57 project) ──

  /** Full cluster → namespace → project tree in one request. */
  getFleet(origin = ''): Observable<FleetCluster[]> {
    let params = new HttpParams();
    if (origin) {
      params = params.set('origin', origin);
    }
    return this.http.get<FleetCluster[]>(`${this.baseUrl}/fleet`, { params });
  }

  getClusters(): Observable<ClusterListItem[]> {
    return this.http.get<ClusterListItem[]>(`${this.baseUrl}/clusters`);
  }

  getClusterStats(cluster: string): Observable<ClusterStats> {
    return this.http.get<ClusterStats>(`${this.baseUrl}/clusters/${encodeURIComponent(cluster)}/stats`);
  }

  getClusterSboms(cluster: string, options?: ClusterSbomOptions): Observable<PaginatedResponse<SBOMListItem>>;
  getClusterSboms(cluster: string, page?: number, pageSize?: number, origin?: string): Observable<PaginatedResponse<SBOMListItem>>;
  getClusterSboms(
    cluster: string,
    pageOrOptions: number | ClusterSbomOptions = 1,
    pageSize = 50,
    origin = '',
  ): Observable<PaginatedResponse<SBOMListItem>> {
    if (typeof pageOrOptions === 'object' && pageOrOptions !== null) {
      const opts = pageOrOptions;
      let params = new HttpParams()
        .set('page', (opts.page ?? 1).toString())
        .set('page_size', (opts.pageSize ?? 50).toString());
      if (opts.origin) params = params.set('origin', opts.origin);
      if (opts.workloadKind) params = params.set('workload_kind', opts.workloadKind);
      if (opts.workloadName) params = params.set('workload_name', opts.workloadName);
      if (opts.workloadUID) params = params.set('workload_uid', opts.workloadUID);
      return this.http.get<PaginatedResponse<SBOMListItem>>(
        `${this.baseUrl}/clusters/${encodeURIComponent(cluster)}/sboms`, { params });
    }

    const page = typeof pageOrOptions === 'number' ? pageOrOptions : 1;
    let params = new HttpParams()
      .set('page', page.toString())
      .set('page_size', pageSize.toString());
    if (origin) {
      params = params.set('origin', origin);
    }
    return this.http.get<PaginatedResponse<SBOMListItem>>(
      `${this.baseUrl}/clusters/${encodeURIComponent(cluster)}/sboms`, { params });
  }

  /**
   * Namespace endpoints take an optional cluster scope, because a namespace
   * name is only unique inside a cluster — `payments` in prod-eu and
   * `payments` in staging are different things and must not be merged.
   */
  getNamespaces(cluster = ''): Observable<NamespaceListItem[]> {
    let params = new HttpParams();
    if (cluster) {
      params = params.set('cluster', cluster);
    }
    return this.http.get<NamespaceListItem[]>(`${this.baseUrl}/namespaces`, { params });
  }

  getNamespaceStats(namespace: string, cluster = ''): Observable<NamespaceStats> {
    let params = new HttpParams();
    if (cluster) {
      params = params.set('cluster', cluster);
    }
    return this.http.get<NamespaceStats>(
      `${this.baseUrl}/namespaces/${encodeURIComponent(namespace)}/stats`, { params });
  }

  getNamespaceSboms(
    namespace: string, cluster = '', page = 1, pageSize = 50, origin = '',
  ): Observable<PaginatedResponse<SBOMListItem>> {
    let params = new HttpParams()
      .set('page', page.toString())
      .set('page_size', pageSize.toString());
    if (cluster) {
      params = params.set('cluster', cluster);
    }
    if (origin) {
      params = params.set('origin', origin);
    }
    return this.http.get<PaginatedResponse<SBOMListItem>>(
      `${this.baseUrl}/namespaces/${encodeURIComponent(namespace)}/sboms`, { params });
  }
}
