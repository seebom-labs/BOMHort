import type {
  CryptoDocument,
  CryptoAgility,
  CryptoCoverage,
  CryptoAssetScope,
  CryptoHistoryRow,
  CryptoInventoryItem,
  CryptoLibraryItem,
  CryptoLibrarySummaryItem,
  CryptoPolicyResponse,
  CryptoProject,
  CryptoSummary,
  OwnerFilter,
  VulnListFilter,
  AffectedProject,
  ArchivedPackageInfo,
  ArchivedRepoGroup,
  ClusterListItem,
  ClusterStats,
  DashboardStats,
  DependencyNode,
  DependencySearchResponse,
  DependencyStatsResponse,
  FleetCluster,
  GlobalSearchResponse,
  ImageDetail,
  ImageListItem,
  KEVStatusResponse,
  LicenseComplianceItem,
  LicenseDiscrepancyItem,
  LicenseExceptionsFile,
  LicenseSourceItem,
  NamespaceListItem,
  NamespaceStats,
  OriginItem,
  PackageDetailResponse,
  PaginatedResponse,
  ProjectDetail,
  ProjectGroupItem,
  ProjectLicenseViolation,
  ProjectLicenseViolationSummary,
  ProjectListItem,
  ProjectPackageItem,
  QualityStatsResponse,
  EPSSStatusResponse,
  RemediationPolicy,
  SBOMDetail,
  SBOMLicenseBreakdownItem,
  SBOMListItem,
  TagListItem,
  ToolQualitySummary,
  VEXStatementItem,
  VersionSkewResponse,
  VulnerabilityListItem,
  ReachabilitySummary,
} from './models';

export interface ApiClientOptions {
  /** Base URL of the API, e.g. `https://bomhort.example.com/api/v1`. Default `/api/v1`. */
  baseUrl?: string;
  /** Sent as `X-API-Key` on every request (AUTH_ENABLED instances). */
  apiKey?: string;
  /** Sent as `Authorization: Bearer …` on every request. */
  token?: string;
  /** Defaults to `globalThis.fetch`; inject for tests or custom transports. */
  fetch?: typeof fetch;
}

export class ApiError extends Error {
  constructor(
    readonly status: number,
    readonly url: string,
    readonly body: string,
  ) {
    super(`${status} ${url}`);
    this.name = 'ApiError';
  }
}

type Params = Record<string, string | number | boolean | undefined>;

/** Query string from the given params; empty strings and undefined are omitted, like the Angular service. */
export function query(params: Params): string {
  const p = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) {
    if (v !== undefined && v !== '') p.set(k, String(v));
  }
  const s = p.toString();
  return s ? `?${s}` : '';
}

function isSignal(val: unknown): val is AbortSignal {
  return typeof val === 'object' && val !== null && 'aborted' in val;
}

/**
 * Framework-free, read-only client for the BOMHort REST API. One method per
 * endpoint, same names and defaults as the Angular `ApiService`, so a
 * component ported to another framework needs no call-site changes.
 */
export interface SbomListOptions {
  page?: number;
  pageSize?: number;
  search?: string;
  project?: string;
  cluster?: string;
  origin?: string;
  workloadKind?: string;
  workloadName?: string;
  workloadUID?: string;
  minQuality?: number;
  digest?: string;
  image?: string;
  signal?: AbortSignal;
}

export interface ClusterSbomOptions {
  page?: number;
  pageSize?: number;
  origin?: string;
  workloadKind?: string;
  workloadName?: string;
  workloadUID?: string;
  signal?: AbortSignal;
}

export class BomhortApiClient {
  readonly baseUrl: string;
  private readonly headers: Record<string, string>;
  private readonly fetchFn: typeof fetch;

  constructor(opts: ApiClientOptions = {}) {
    this.baseUrl = (opts.baseUrl ?? '/api/v1').replace(/\/$/, '');
    this.headers = {};
    if (opts.apiKey) this.headers['X-API-Key'] = opts.apiKey;
    if (opts.token) this.headers['Authorization'] = `Bearer ${opts.token}`;
    this.fetchFn = opts.fetch ?? ((input, init) => fetch(input, init));
  }

  private async get<T>(path: string, signal?: AbortSignal): Promise<T> {
    const url = `${this.baseUrl}${path}`;
    const res = await this.fetchFn(url, { headers: { Accept: 'application/json', ...this.headers }, signal });
    if (!res.ok) throw new ApiError(res.status, url, await res.text());
    return (await res.json()) as T;
  }

  private async post<T>(path: string, body: string, signal?: AbortSignal): Promise<T> {
    const url = `${this.baseUrl}${path}`;
    const res = await this.fetchFn(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Accept: 'application/json', ...this.headers },
      body,
      signal,
    });
    if (!res.ok) throw new ApiError(res.status, url, await res.text());
    return (await res.json()) as T;
  }

  getDashboardStats(signal?: AbortSignal): Promise<DashboardStats>;
  getDashboardStats(owner?: OwnerFilter, signal?: AbortSignal): Promise<DashboardStats>;
  getDashboardStats(ownerOrSignal?: OwnerFilter | AbortSignal, maybeSignal?: AbortSignal): Promise<DashboardStats> {
    const owner = isSignal(ownerOrSignal) ? {} : (ownerOrSignal ?? {});
    const signal = isSignal(ownerOrSignal) ? ownerOrSignal : maybeSignal;
    return this.get(`/stats/dashboard${query({ ...owner })}`, signal);
  }

  getQualityStats(signal?: AbortSignal): Promise<QualityStatsResponse> {
    return this.get('/stats/quality', signal);
  }

  getEpssStatus(signal?: AbortSignal): Promise<EPSSStatusResponse> {
    return this.get('/epss/status', signal);
  }

  getSboms(options?: SbomListOptions): Promise<PaginatedResponse<SBOMListItem>>;
  getSboms(page?: number, pageSize?: number, search?: string, project?: string, signal?: AbortSignal): Promise<PaginatedResponse<SBOMListItem>>;
  getSboms(page?: number, pageSize?: number, search?: string, project?: string, minQuality?: number, signal?: AbortSignal): Promise<PaginatedResponse<SBOMListItem>>;
  getSboms(page?: number, pageSize?: number, search?: string, project?: string, origin?: string, signal?: AbortSignal): Promise<PaginatedResponse<SBOMListItem>>;
  getSboms(page?: number, pageSize?: number, search?: string, project?: string, origin?: string, minQuality?: number, signal?: AbortSignal): Promise<PaginatedResponse<SBOMListItem>>;
  getSboms(page?: number, pageSize?: number, search?: string, project?: string, origin?: string, minQuality?: number, digest?: string, signal?: AbortSignal): Promise<PaginatedResponse<SBOMListItem>>;
  getSboms(
    pageOrOptions: number | SbomListOptions = 1,
    pageSize = 50,
    search = '',
    project = '',
    originOrQualityOrSignal?: string | number | AbortSignal,
    minQualityOrSignal?: number | AbortSignal,
    digestOrSignal?: string | AbortSignal,
    maybeSignal?: AbortSignal,
  ): Promise<PaginatedResponse<SBOMListItem>> {
    let page = 1;
    let cluster = '';
    let origin = '';
    let workloadKind = '';
    let workloadName = '';
    let workloadUID = '';
    let minQuality = 0;
    let digest = '';
    let signal: AbortSignal | undefined;

    if (typeof pageOrOptions === 'object' && pageOrOptions !== null && !isSignal(pageOrOptions)) {
      page = pageOrOptions.page ?? 1;
      pageSize = pageOrOptions.pageSize ?? 50;
      search = pageOrOptions.search ?? '';
      project = pageOrOptions.project ?? '';
      cluster = pageOrOptions.cluster ?? '';
      origin = pageOrOptions.origin ?? '';
      workloadKind = pageOrOptions.workloadKind ?? '';
      workloadName = pageOrOptions.workloadName ?? '';
      workloadUID = pageOrOptions.workloadUID ?? '';
      minQuality = pageOrOptions.minQuality ?? 0;
      digest = pageOrOptions.digest ?? '';
      signal = pageOrOptions.signal;
    } else {
      page = typeof pageOrOptions === 'number' ? pageOrOptions : 1;
      origin = typeof originOrQualityOrSignal === 'string' ? originOrQualityOrSignal : '';
      minQuality = typeof originOrQualityOrSignal === 'number'
        ? originOrQualityOrSignal
        : typeof minQualityOrSignal === 'number'
          ? minQualityOrSignal
          : 0;
      digest = typeof digestOrSignal === 'string' ? digestOrSignal : '';
      signal = isSignal(originOrQualityOrSignal)
        ? originOrQualityOrSignal
        : isSignal(minQualityOrSignal)
          ? minQualityOrSignal
          : isSignal(digestOrSignal)
            ? digestOrSignal
            : maybeSignal;
    }

    return this.get(
      `/sboms${query({
        page,
        page_size: pageSize,
        search,
        project,
        cluster,
        origin,
        workload_kind: workloadKind || undefined,
        workload_name: workloadName || undefined,
        workload_uid: workloadUID || undefined,
        min_quality: minQuality > 0 ? minQuality : undefined,
        digest: digest || undefined,
      })}`,
      signal,
    );
  }

  getImage(digest: string, signal?: AbortSignal): Promise<ImageDetail>;
  getImage(digest: string, page?: number, pageSize?: number, signal?: AbortSignal): Promise<ImageDetail>;
  getImage(
    digest: string,
    pageOrSignal?: number | AbortSignal,
    pageSizeOrSignal?: number | AbortSignal,
    maybeSignal?: AbortSignal,
  ): Promise<ImageDetail> {
    const page = typeof pageOrSignal === 'number' ? pageOrSignal : 1;
    const pageSize = typeof pageSizeOrSignal === 'number' ? pageSizeOrSignal : 50;
    const signal = isSignal(pageOrSignal)
      ? pageOrSignal
      : isSignal(pageSizeOrSignal)
        ? pageSizeOrSignal
        : maybeSignal;
    return this.get(
      `/images/${encodeURIComponent(digest)}${query({ page, page_size: pageSize })}`,
      signal,
    );
  }

  async checkImage(digest: string, signal?: AbortSignal): Promise<boolean> {
    const url = `${this.baseUrl}/images/${encodeURIComponent(digest)}`;
    const res = await this.fetchFn(url, { method: 'HEAD', headers: this.headers, signal });
    if (res.status === 200) return true;
    if (res.status === 404) return false;
    throw new ApiError(res.status, url, await res.text());
  }

  getSbomDetail(sbomId: string, signal?: AbortSignal): Promise<SBOMDetail> {
    return this.get(`/sboms/${sbomId}/detail`, signal);
  }

  getSbomDependencies(sbomId: string, signal?: AbortSignal): Promise<DependencyNode[]> {
    return this.get(`/sboms/${sbomId}/dependencies`, signal);
  }

  getSbomVulnerabilities(sbomId: string, signal?: AbortSignal): Promise<VulnerabilityListItem[]>;
  getSbomVulnerabilities(sbomId: string, scope?: string, signal?: AbortSignal): Promise<VulnerabilityListItem[]>;
  getSbomVulnerabilities(sbomId: string, scope?: string, reachability?: string, signal?: AbortSignal): Promise<VulnerabilityListItem[]>;
  getSbomVulnerabilities(sbomId: string, scope?: string, reachability?: string, kind?: string, signal?: AbortSignal): Promise<VulnerabilityListItem[]>;
  getSbomVulnerabilities(
    sbomId: string,
    scopeOrSignal?: string | AbortSignal,
    reachabilityOrSignal?: string | AbortSignal,
    kindOrSignal?: string | AbortSignal,
    signal?: AbortSignal,
  ): Promise<VulnerabilityListItem[]> {
    const scope = typeof scopeOrSignal === 'string' ? scopeOrSignal : '';
    const reachability = typeof reachabilityOrSignal === 'string' ? reachabilityOrSignal : '';
    const kind = typeof kindOrSignal === 'string' ? kindOrSignal : '';
    const sig = isSignal(scopeOrSignal)
      ? scopeOrSignal
      : isSignal(reachabilityOrSignal)
        ? reachabilityOrSignal
        : isSignal(kindOrSignal)
          ? kindOrSignal
          : signal;
    return this.get(`/sboms/${sbomId}/vulnerabilities${query({ scope, reachability, kind })}`, sig);
  }

  getSbomVex(sbomId: string, signal?: AbortSignal): Promise<VEXStatementItem[]> {
    return this.get(`/sboms/${sbomId}/vex`, signal);
  }

  getSbomLicenses(sbomId: string, signal?: AbortSignal): Promise<SBOMLicenseBreakdownItem[]> {
    return this.get(`/sboms/${sbomId}/licenses`, signal);
  }

  getSbomDownloadUrl(sbomId: string): string {
    return `${this.baseUrl}/sboms/${sbomId}/download`;
  }

  vulnerabilityReportUrl(scope = '', owner: VulnListFilter = {}, reachability = ''): string {
    return `${this.baseUrl}/reports/vulnerabilities${query({ format: 'csv', scope, reachability, ...owner })}`;
  }

  getVulnerabilities(page?: number, pageSize?: number, scope?: string, signal?: AbortSignal): Promise<PaginatedResponse<VulnerabilityListItem>>;
  getVulnerabilities(page?: number, pageSize?: number, scope?: string, origin?: string, signal?: AbortSignal): Promise<PaginatedResponse<VulnerabilityListItem>>;
  getVulnerabilities(page?: number, pageSize?: number, scope?: string, owner?: VulnListFilter, signal?: AbortSignal): Promise<PaginatedResponse<VulnerabilityListItem>>;
  getVulnerabilities(page?: number, pageSize?: number, scope?: string, owner?: VulnListFilter, reachability?: string, signal?: AbortSignal): Promise<PaginatedResponse<VulnerabilityListItem>>;
  getVulnerabilities(
    page = 1,
    pageSize = 50,
    scope = '',
    ownerOrOriginOrSignal?: VulnListFilter | string | AbortSignal,
    reachabilityOrSignal?: string | AbortSignal,
    maybeSignal?: AbortSignal,
  ): Promise<PaginatedResponse<VulnerabilityListItem>> {
    let owner: VulnListFilter = {};
    let reachability = '';
    let signal: AbortSignal | undefined = maybeSignal;
    if (isSignal(ownerOrOriginOrSignal)) {
      signal = ownerOrOriginOrSignal;
    } else if (typeof ownerOrOriginOrSignal === 'string') {
      owner = { origin: ownerOrOriginOrSignal };
    } else if (ownerOrOriginOrSignal && typeof ownerOrOriginOrSignal === 'object') {
      owner = ownerOrOriginOrSignal;
    }
    if (isSignal(reachabilityOrSignal)) {
      signal = reachabilityOrSignal;
    } else if (typeof reachabilityOrSignal === 'string') {
      reachability = reachabilityOrSignal;
    }
    return this.get(`/vulnerabilities${query({ page, page_size: pageSize, scope, reachability, ...owner })}`, signal);
  }

  uploadEvidence(sbomId: string, evidenceJson: string | object, ref = '', signal?: AbortSignal): Promise<ReachabilitySummary> {
    const body = typeof evidenceJson === 'string' ? evidenceJson : JSON.stringify(evidenceJson);
    return this.post(`/sboms/${encodeURIComponent(sbomId)}/evidence${query({ ref })}`, body, signal);
  }

  getAffectedProjectsByCVE(vulnId: string, signal?: AbortSignal): Promise<AffectedProject[]>;
  getAffectedProjectsByCVE(vulnId: string, owner?: OwnerFilter, signal?: AbortSignal): Promise<AffectedProject[]>;
  getAffectedProjectsByCVE(vulnId: string, ownerOrSignal?: OwnerFilter | AbortSignal, maybeSignal?: AbortSignal): Promise<AffectedProject[]> {
    const owner = isSignal(ownerOrSignal) ? {} : (ownerOrSignal ?? {});
    const signal = isSignal(ownerOrSignal) ? ownerOrSignal : maybeSignal;
    return this.get(`/vulnerabilities/${vulnId}/affected-projects${query({ ...owner })}`, signal);
  }

  getLicenseCompliance(license?: string, signal?: AbortSignal): Promise<LicenseComplianceItem[]> {
    return this.get(`/licenses/compliance${query({ license })}`, signal);
  }

  getLicenseSources(signal?: AbortSignal): Promise<LicenseSourceItem[]> {
    return this.get('/licenses/sources', signal);
  }

  getLicenseDiscrepancies(filter?: { sbom_id?: string; project?: string; cluster?: string; namespace?: string; search?: string; page?: number; page_size?: number }, signal?: AbortSignal): Promise<PaginatedResponse<LicenseDiscrepancyItem>> {
    return this.get(`/licenses/discrepancies${query(filter || {})}`, signal);
  }

  getSbomNoticesUrl(id: string): string {
    return `${this.baseUrl}/sboms/${encodeURIComponent(id)}/notices`;
  }

  getProjectNoticesUrl(name: string, version?: string): string {
    return `${this.baseUrl}/projects/${encodeURIComponent(name)}/notices${query({ version })}`;
  }

  getProjectsWithLicenseViolations(signal?: AbortSignal): Promise<ProjectLicenseViolation[]> {
    return this.get('/projects/license-compliance', signal);
  }

  getProjectLicenseViolationSummaries(search = '', signal?: AbortSignal): Promise<ProjectLicenseViolationSummary[]> {
    return this.get(`/projects/license-compliance${query({ summary: 'true', search })}`, signal);
  }

  getDependencyStats(limit = 50, signal?: AbortSignal): Promise<DependencyStatsResponse> {
    return this.get(`/stats/dependencies${query({ limit })}`, signal);
  }

  getVersionSkew(page = 1, pageSize = 50, search = '', signal?: AbortSignal): Promise<VersionSkewResponse> {
    return this.get(`/stats/version-skew${query({ page, page_size: pageSize, search })}`, signal);
  }

  getVEXStatements(page = 1, pageSize = 50, signal?: AbortSignal): Promise<PaginatedResponse<VEXStatementItem>> {
    return this.get(`/vex/statements${query({ page, page_size: pageSize })}`, signal);
  }

  getLicenseExceptions(signal?: AbortSignal): Promise<LicenseExceptionsFile> {
    return this.get('/license-exceptions', signal);
  }

  getPrivateVulnerabilities(signal?: AbortSignal): Promise<any[]> {
    return this.get('/private-vulnerabilities', signal);
  }

  getRemediationPolicy(signal?: AbortSignal): Promise<RemediationPolicy> {
    return this.get('/remediation-policy', signal);
  }

  getArchivedPackages(sbomId?: string, signal?: AbortSignal): Promise<ArchivedPackageInfo[]> {
    return this.get(`/packages/archived${query({ sbom_id: sbomId })}`, signal);
  }

  getArchivedRepos(page = 1, pageSize = 20, signal?: AbortSignal): Promise<PaginatedResponse<ArchivedRepoGroup>> {
    return this.get(`/packages/archived/repos${query({ page, page_size: pageSize })}`, signal);
  }

  searchPackages(q: string, page = 1, pageSize = 50, signal?: AbortSignal): Promise<DependencySearchResponse> {
    return this.get(`/packages/search${query({ q, page, page_size: pageSize })}`, signal);
  }

  getPackageDetail(name: string, page?: number, pageSize?: number, signal?: AbortSignal): Promise<PackageDetailResponse>;
  getPackageDetail(name: string, page?: number, pageSize?: number, ecosystem?: string, signal?: AbortSignal): Promise<PackageDetailResponse>;
  getPackageDetail(
    name: string,
    page = 1,
    pageSize = 50,
    ecosystemOrSignal?: string | AbortSignal,
    signal?: AbortSignal,
  ): Promise<PackageDetailResponse> {
    const ecosystem = typeof ecosystemOrSignal === 'string' ? ecosystemOrSignal : '';
    const sig = isSignal(ecosystemOrSignal) ? ecosystemOrSignal : signal;
    return this.get(`/packages/detail${query({ name, page, page_size: pageSize, ecosystem: ecosystem || undefined })}`, sig);
  }

  getProjects(page?: number, pageSize?: number, search?: string, tag?: string, signal?: AbortSignal): Promise<PaginatedResponse<ProjectListItem>>;
  getProjects(page?: number, pageSize?: number, search?: string, tag?: string, origin?: string, signal?: AbortSignal): Promise<PaginatedResponse<ProjectListItem>>;
  getProjects(
    page = 1,
    pageSize = 50,
    search = '',
    tag = '',
    originOrSignal?: string | AbortSignal,
    maybeSignal?: AbortSignal,
  ): Promise<PaginatedResponse<ProjectListItem>> {
    const origin = typeof originOrSignal === 'string' ? originOrSignal : '';
    const signal = isSignal(originOrSignal) ? originOrSignal : maybeSignal;
    return this.get(`/projects${query({ page, page_size: pageSize, search, tag, origin })}`, signal);
  }

  getProjectGroups(page?: number, pageSize?: number, search?: string, tag?: string, signal?: AbortSignal): Promise<PaginatedResponse<ProjectGroupItem>>;
  getProjectGroups(page?: number, pageSize?: number, search?: string, tag?: string, origin?: string, signal?: AbortSignal): Promise<PaginatedResponse<ProjectGroupItem>>;
  getProjectGroups(
    page = 1,
    pageSize = 50,
    search = '',
    tag = '',
    originOrSignal?: string | AbortSignal,
    maybeSignal?: AbortSignal,
  ): Promise<PaginatedResponse<ProjectGroupItem>> {
    const origin = typeof originOrSignal === 'string' ? originOrSignal : '';
    const signal = isSignal(originOrSignal) ? originOrSignal : maybeSignal;
    return this.get(`/projects${query({ group_by: 'parent', page, page_size: pageSize, search, tag, origin })}`, signal);
  }

  getTags(signal?: AbortSignal): Promise<TagListItem[]> {
    return this.get('/tags', signal);
  }

  getOrigins(signal?: AbortSignal): Promise<OriginItem[]> {
    return this.get('/origins', signal);
  }

  getProjectDetail(name: string, signal?: AbortSignal): Promise<ProjectDetail> {
    return this.get(`/projects/${encodeURIComponent(name)}`, signal);
  }

  getProjectCrypto(name: string, version: string, page = 1, signal?: AbortSignal): Promise<CryptoProject> {
    return this.get(`/projects/${encodeURIComponent(name)}/crypto${query({ page, page_size: 50, version })}`, signal);
  }

  getProjectCryptoHistory(name: string, page = 1, signal?: AbortSignal): Promise<PaginatedResponse<CryptoHistoryRow>> {
    return this.get(`/projects/${encodeURIComponent(name)}/crypto/history${query({ page, page_size: 50 })}`, signal);
  }

  getDocumentCrypto(id: string, page = 1, signal?: AbortSignal): Promise<CryptoDocument> {
    return this.get(`/sboms/${encodeURIComponent(id)}/crypto${query({ page, page_size: 50 })}`, signal);
  }

  getCryptoInventory(cryptoClass: string, historical: boolean, page = 1, project: string | AbortSignal = '', scope: CryptoAssetScope | AbortSignal = {}, signal?: AbortSignal): Promise<PaginatedResponse<CryptoInventoryItem>> {
    const filter = isSignal(scope) ? {} : scope;
    return this.get(`/crypto/inventory${query({ page, page_size: 50, class: cryptoClass, historical: historical ? 'true' : undefined, project: isSignal(project) ? '' : project, ...filter })}`, isSignal(project) ? project : isSignal(scope) ? scope : signal);
  }

  getCryptoPolicy(cryptoClass: string, historical: boolean, page = 1, project: string | AbortSignal = '', scope: CryptoAssetScope | AbortSignal = {}, signal?: AbortSignal): Promise<CryptoPolicyResponse> {
    const filter = isSignal(scope) ? {} : scope;
    return this.get(`/crypto/policy${query({ page, page_size: 50, class: cryptoClass, historical: historical ? 'true' : undefined, project: isSignal(project) ? '' : project, ...filter })}`, isSignal(project) ? project : isSignal(scope) ? scope : signal);
  }

  getCryptoLibraries(project: string, version: string, historical: boolean, page = 1, cluster = '', tag = '', namespace: string | AbortSignal = '', signal?: AbortSignal): Promise<PaginatedResponse<CryptoLibraryItem>> {
    return this.get(`/crypto/libraries${query({ project, version, historical: historical ? 'true' : undefined, page, page_size: 50, cluster, tag, namespace: isSignal(namespace) ? '' : namespace })}`, isSignal(namespace) ? namespace : signal);
  }

  getCryptoLibrarySummary(project: string, version: string, historical: boolean, page = 1, cluster = '', tag = '', namespace: string | AbortSignal = '', signal?: AbortSignal): Promise<PaginatedResponse<CryptoLibrarySummaryItem>> {
    return this.get(`/crypto/libraries/summary${query({ project, version, historical: historical ? 'true' : undefined, page, page_size: 50, cluster, tag, namespace: isSignal(namespace) ? '' : namespace })}`, isSignal(namespace) ? namespace : signal);
  }

  getCryptoCoverage(historical: boolean, scope: Pick<OwnerFilter, 'project' | 'cluster' | 'namespace' | 'tag'> | AbortSignal = {}, signal?: AbortSignal): Promise<CryptoCoverage> {
    const filter = isSignal(scope) ? {} : scope;
    return this.get(`/crypto/coverage${query({ historical: historical ? 'true' : undefined, ...filter })}`, isSignal(scope) ? scope : signal);
  }

  getCryptoSummary(scope: (Pick<OwnerFilter, 'project' | 'cluster' | 'namespace' | 'tag'> & { version?: string; historical?: boolean }) = {}, signal?: AbortSignal): Promise<CryptoSummary> {
    return this.get(`/crypto/summary${query({ project: scope.project, cluster: scope.cluster, namespace: scope.namespace, tag: scope.tag, version: scope.version, historical: scope.historical ? 'true' : undefined })}`, signal);
  }

  getCryptoAgility(scope: (Pick<OwnerFilter, 'project' | 'cluster' | 'namespace' | 'tag'> & { version?: string; historical?: boolean }) = {}, signal?: AbortSignal): Promise<CryptoAgility> {
    return this.get(`/crypto/agility${query({ project: scope.project, cluster: scope.cluster, namespace: scope.namespace, tag: scope.tag, version: scope.version, historical: scope.historical ? 'true' : undefined })}`, signal);
  }

  getCryptoCertificates(project: string, historical: boolean, days = 90, page = 1, scope: Pick<OwnerFilter, 'cluster' | 'namespace' | 'tag'> | AbortSignal = {}, signal?: AbortSignal): Promise<PaginatedResponse<CryptoInventoryItem>> {
    const filter = isSignal(scope) ? {} : scope;
    return this.get(`/crypto/certificates${query({ expires_within: `${days}d`, page, page_size: 50, project, historical: historical ? 'true' : undefined, ...filter })}`, isSignal(scope) ? scope : signal);
  }

  cryptoInventoryReportUrl(cryptoClass: string, historical: boolean, project = '', scope: CryptoAssetScope = {}): string {
    return `${this.baseUrl}/reports/crypto-inventory${query({ class: cryptoClass, historical: historical ? 'true' : undefined, project, ...scope })}`;
  }

  cryptoPolicyReportUrl(cryptoClass: string, historical: boolean, project = '', scope: CryptoAssetScope = {}): string {
    return `${this.baseUrl}/reports/crypto-policy${query({ class: cryptoClass, historical: historical ? 'true' : undefined, project, ...scope })}`;
  }

  cryptoMigrationReportUrl(cryptoClass: string, historical: boolean, project = '', scope: CryptoAssetScope = {}): string {
    return `${this.baseUrl}/reports/crypto-migration${query({ class: cryptoClass, historical: historical ? 'true' : undefined, project, ...scope })}`;
  }

  getProjectSboms(name: string, page = 1, pageSize = 50, signal?: AbortSignal): Promise<PaginatedResponse<SBOMListItem>> {
    return this.get(`/projects/${encodeURIComponent(name)}/sboms${query({ page, page_size: pageSize })}`, signal);
  }

  getProjectVulnerabilities(name: string, scope?: string, signal?: AbortSignal): Promise<VulnerabilityListItem[]>;
  getProjectVulnerabilities(name: string, scope?: string, kind?: string, signal?: AbortSignal): Promise<VulnerabilityListItem[]>;
  getProjectVulnerabilities(
    name: string,
    scope = '',
    kindOrSignal?: string | AbortSignal,
    signal?: AbortSignal,
  ): Promise<VulnerabilityListItem[]> {
    const kind = typeof kindOrSignal === 'string' ? kindOrSignal : '';
    const sig = isSignal(kindOrSignal) ? kindOrSignal : signal;
    return this.get(`/projects/${encodeURIComponent(name)}/vulnerabilities${query({ scope, kind })}`, sig);
  }

  getProjectPackages(name: string, page = 1, pageSize = 50, search = '', signal?: AbortSignal): Promise<PaginatedResponse<ProjectPackageItem>> {
    return this.get(`/projects/${encodeURIComponent(name)}/packages${query({ page, page_size: pageSize, search })}`, signal);
  }

  globalSearch(q: string, limit?: number, signal?: AbortSignal): Promise<GlobalSearchResponse> {
    return this.get(`/search${query({ q, limit })}`, signal);
  }

  getFleet(signal?: AbortSignal): Promise<FleetCluster[]>;
  getFleet(origin?: string, signal?: AbortSignal): Promise<FleetCluster[]>;
  getFleet(originOrSignal?: string | AbortSignal, maybeSignal?: AbortSignal): Promise<FleetCluster[]> {
    const origin = typeof originOrSignal === 'string' ? originOrSignal : '';
    const signal = isSignal(originOrSignal) ? originOrSignal : maybeSignal;
    return this.get(`/fleet${query({ origin })}`, signal);
  }

  getClusters(signal?: AbortSignal): Promise<ClusterListItem[]> {
    return this.get('/clusters', signal);
  }

  getClusterStats(cluster: string, signal?: AbortSignal): Promise<ClusterStats> {
    return this.get(`/clusters/${encodeURIComponent(cluster)}/stats`, signal);
  }

  getClusterSboms(cluster: string, options?: ClusterSbomOptions): Promise<PaginatedResponse<SBOMListItem>>;
  getClusterSboms(cluster: string, page?: number, pageSize?: number, signal?: AbortSignal): Promise<PaginatedResponse<SBOMListItem>>;
  getClusterSboms(cluster: string, page?: number, pageSize?: number, origin?: string, signal?: AbortSignal): Promise<PaginatedResponse<SBOMListItem>>;
  getClusterSboms(
    cluster: string,
    pageOrOptions: number | ClusterSbomOptions = 1,
    pageSize = 50,
    originOrSignal?: string | AbortSignal,
    maybeSignal?: AbortSignal,
  ): Promise<PaginatedResponse<SBOMListItem>> {
    let page = 1;
    let origin = '';
    let workloadKind = '';
    let workloadName = '';
    let workloadUID = '';
    let signal: AbortSignal | undefined;

    if (typeof pageOrOptions === 'object' && pageOrOptions !== null && !isSignal(pageOrOptions)) {
      page = pageOrOptions.page ?? 1;
      pageSize = pageOrOptions.pageSize ?? 50;
      origin = pageOrOptions.origin ?? '';
      workloadKind = pageOrOptions.workloadKind ?? '';
      workloadName = pageOrOptions.workloadName ?? '';
      workloadUID = pageOrOptions.workloadUID ?? '';
      signal = pageOrOptions.signal;
    } else {
      page = typeof pageOrOptions === 'number' ? pageOrOptions : 1;
      origin = typeof originOrSignal === 'string' ? originOrSignal : '';
      signal = isSignal(originOrSignal) ? originOrSignal : maybeSignal;
    }

    return this.get(
      `/clusters/${encodeURIComponent(cluster)}/sboms${query({
        page,
        page_size: pageSize,
        origin,
        workload_kind: workloadKind || undefined,
        workload_name: workloadName || undefined,
        workload_uid: workloadUID || undefined,
      })}`,
      signal,
    );
  }

  getNamespaces(cluster = '', signal?: AbortSignal): Promise<NamespaceListItem[]> {
    return this.get(`/namespaces${query({ cluster })}`, signal);
  }

  getNamespaceStats(namespace: string, cluster = '', signal?: AbortSignal): Promise<NamespaceStats> {
    return this.get(`/namespaces/${encodeURIComponent(namespace)}/stats${query({ cluster })}`, signal);
  }

  getNamespaceSboms(namespace: string, cluster?: string, page?: number, pageSize?: number, signal?: AbortSignal): Promise<PaginatedResponse<SBOMListItem>>;
  getNamespaceSboms(namespace: string, cluster?: string, page?: number, pageSize?: number, origin?: string, signal?: AbortSignal): Promise<PaginatedResponse<SBOMListItem>>;
  getNamespaceSboms(
    namespace: string,
    cluster = '',
    page = 1,
    pageSize = 50,
    originOrSignal?: string | AbortSignal,
    maybeSignal?: AbortSignal,
  ): Promise<PaginatedResponse<SBOMListItem>> {
    const origin = typeof originOrSignal === 'string' ? originOrSignal : '';
    const signal = isSignal(originOrSignal) ? originOrSignal : maybeSignal;
    return this.get(`/namespaces/${encodeURIComponent(namespace)}/sboms${query({ cluster, page, page_size: pageSize, origin })}`, signal);
  }

  getKevStatus(signal?: AbortSignal): Promise<KEVStatusResponse> {
    return this.get('/kev/status', signal);
  }
}
