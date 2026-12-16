export interface CryptoProjectDocument {
  sbom_id: string;
  source_file: string;
  version: string;
  cluster: string;
  namespace: string;
  inspected: boolean;
  asset_count: number;
}

export interface CryptoProject extends PaginatedResponse<CryptoProjectDocument> {
  project: string;
  version: string;
}

export interface CryptoHistoryRow {
  version: string;
  cluster: string;
  namespace: string;
  documents: number;
  inspected: number;
  with_assets: number;
  assets: number;
  quantum_vulnerable: number;
  quantum_reduced: number;
  pqc: number;
  hybrid: number;
  unknown: number;
}

export type CryptoAssetScope = Pick<OwnerFilter, 'cluster' | 'namespace' | 'tag'> & {
  q?: string; version?: string; primitive?: string; parameter_set?: string;
  protocol_version?: string; cert_issuer?: string; suite_class?: string; sort?: string;
};

export interface CryptoAsset {
  ref: string;
  name: string;
  quantum_class: 'quantum_vulnerable' | 'quantum_reduced' | 'pqc' | 'hybrid' | 'unknown';
  used_by_refs: string[] | null;
  used_by_components?: { ref: string; name: string }[];
  used_by_truncated?: boolean;
  signature_algorithm?: string;
  certificate_evidence?: {
    serial_number?: string;
    sha256_fingerprint?: string;
    schema_serial_number?: string;
    schema_fingerprint?: { alg: string; content: string };
  } | null;
  suite_indicators?: { name: string; classes: CryptoAsset['quantum_class'][]; unresolved_refs: number }[];
  properties: {
    assetType: string;
    algorithmProperties?: {
      primitive: string;
      parameterSetIdentifier: string;
      curve: string;
      ellipticCurve?: string;
      classicalSecurityLevel?: number | null;
      nistQuantumSecurityLevel?: number | null;
      cryptoFunctions?: string[] | null;
      mode?: string;
      padding?: string;
    } | null;
    certificateProperties?: {
      subjectName: string;
      issuerName: string;
      notValidBefore?: string;
      notValidAfter: string;
      signatureAlgorithmRef?: string;
      subjectPublicKeyRef?: string;
      certificateFormat?: string;
    } | null;
    protocolProperties?: Record<string, unknown> | null;
    relatedCryptoMaterialProperties?: Record<string, unknown> | null;
  };
}

export interface CryptoDocumentSource {
  timestamp: string;
  tools: string[];
  description: string;
}

export interface CryptoProbeEvidence {
  group: string;
  group_class: CryptoProbeClass;
  signature: string;
  signature_class: CryptoProbeClass;
  cipher_suite: string;
}

export type CryptoProbeClass = 'hybrid' | 'quantum_vulnerable' | 'pqc' | 'quantum_reduced' | 'unknown';

export interface CryptoEndpointEvidence {
  ref: string;
  name: string;
  default_probe: CryptoProbeEvidence;
  tls12_probe: CryptoProbeEvidence;
  tls13_accepted_groups: string[];
  tls12_accepted_groups: string[];
  ambiguous_properties: string[];
  ambiguous_ref: boolean;
  dependency_refs: string[];
  dependency_refs_truncated: boolean;
  dependency_refs_status?: 'complete' | 'unreported' | 'incomplete';
}

export interface CryptoDocument extends PaginatedResponse<CryptoAsset> {
  inspected: boolean;
  source?: CryptoDocumentSource;
  endpoints?: CryptoEndpointEvidence[];
  endpoints_truncated?: boolean;
}

export interface CryptoInventoryItem extends CryptoAsset {
  project: string;
  version: string;
  sbom_id: string;
  source_file: string;
  cluster: string;
  namespace: string;
}

export interface CryptoPolicyFinding {
  rule_id?: string;
  status: 'allowed' | 'violation' | 'warning' | 'deprecated' | 'exception' | 'unknown';
  reason?: string;
  sunset?: string;
}

export interface CryptoPolicyItem extends CryptoInventoryItem {
  findings: CryptoPolicyFinding[];
}

export interface CryptoPolicyResponse extends PaginatedResponse<CryptoPolicyItem> {
  policy_present: boolean;
}

export interface CryptoLibraryItem {
  project: string;
  version: string;
  sbom_id: string;
  source_file: string;
  cluster: string;
  namespace: string;
  package_name: string;
  package_version: string;
  purl: string;
  open_vulnerabilities: number;
  project_count: number;
  match: string;
  name: string;
  provides: string[] | null;
  pqc_from?: string;
  pqc_source?: string;
  deprecated?: boolean;
  pqc_capability: 'unknown' | 'catalogued_capability';
  reason?: string;
}

export interface CryptoLibrarySummaryItem {
  match: string;
  name: string;
  provides: string[] | null;
  package_version: string;
  project_count: number;
  document_count: number;
  open_vulnerabilities: number;
  pqc_capability: 'unknown' | 'catalogued_capability';
  pqc_from?: string;
  pqc_source?: string;
  deprecated?: boolean;
  reason?: string;
}

export interface CryptoCoverage {
  documents: number;
  inspected: number;
  with_assets: number;
  without_assets: number;
  uninspected: number;
}

export interface CryptoSummary {
  total: number;
  quantum_vulnerable: number;
  quantum_reduced: number;
  pqc: number;
  hybrid: number;
  unknown: number;
  primitives: { primitive: string; count: number }[];
}

export interface CryptoAgility {
  suites: number;
  suites_pqc: number;
  suites_hybrid: number;
  suites_unresolved: number;
  protocols_without_suite_indicators: number;
  algorithms_without_function: number;
  functions: { function: string; algorithms: number }[];
}

/** One severity breakdown; `scope_breakdown` carries one per dependency scope. */
export interface SeverityCounts {
  total: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
}

export type ScopeBreakdown = Partial<Record<DependencyScope, SeverityCounts>>;

export interface DashboardStats {
  total_sboms: number;
  total_packages: number;
  total_vulnerabilities: number;
  effective_vulnerabilities: number;
  suppressed_by_vex: number;
  critical_vulns: number;
  high_vulns: number;
  medium_vulns: number;
  low_vulns: number;
  scope_breakdown?: ScopeBreakdown;
  license_breakdown: Record<string, number>;
  origin_breakdown?: Record<string, number>;
  exempted_packages: number;
  total_vex_statements: number;
  last_cve_refresh?: string;
  new_vulns_since_refresh?: number;
  archived_repos_count?: number;
  low_quality_sboms?: number;
  average_quality_score?: number;
  overdue_count?: number;
  due_within_7d_count?: number;
  /** Count of findings listed in the CISA KEV catalogue (#410). */
  kev_count?: number;
}

export interface ArchivedPackageInfo {
  sbom_id: string;
  source_file: string;
  project_name: string;
  project_version: string;
  package_name: string;
  package_purl: string;
  repo: string;
  last_pushed: string;
  stars: number;
}

/** One archived GitHub repository with the SBOMs depending on it (GET /packages/archived/repos). */
export interface ArchivedRepoGroup {
  repo: string;
  stars: number;
  last_pushed: string;
  sboms: ArchivedRepoSBOM[];
}

export interface ArchivedRepoSBOM {
  sbom_id: string;
  project_name: string;
  project_version: string;
}

export interface PaginatedResponse<T> {
  data: T[];
  total: number;
  page: number;
  page_size: number;
}

export interface SBOMListItem {
  sbom_id: string;
  source_file: string;
  spdx_version: string;
  document_name: string;
  /** Version of the described product; omitted when the document states none. */
  document_version?: string;
  package_count: number;
  vuln_count: number;
  crypto_inspected?: boolean;
  crypto_asset_count?: number;
  ingested_at: string;
  /** Source attribution (#332); omitted by the API when unknown. */
  source_repo?: string;
  source_ref?: string;
  /** Ownership and provenance dimensions (#177, #455); omitted when unset. */
  cluster?: string;
  namespace?: string;
  project?: string;
  origin?: string;
  /** Workload identity (#458); omitted when unset. */
  workload_kind?: string;
  workload_name?: string;
  workload_uid?: string;
  /** Quality evaluation score (0-100) and deduction flags (#537). */
  quality_score?: number;
  quality_flags?: string[];
  /** Image reference and digest (#457). */
  image_ref?: string;
  image_digest?: string;
}

/** Status an advisory feed reports for a finding. */
export type AdvisoryStatus =
  | 'affected'
  | 'under_investigation'
  | 'pending_upstream_fix'
  | 'fix_not_planned'
  | 'not_affected';

/** One component entry of an advisory-feed finding. */
export interface AdvisoryComponent {
  purl?: string;
  location?: string;
  architecture?: string;
}

export interface VulnerabilityListItem {
  vuln_id: string;
  /** CVE of the finding when one exists (#412): vuln_id itself or a CVE alias. */
  cve_id?: string;
  /** Other OSV ids of the same flaw (GHSA <-> CVE <-> GO-…), sorted (#412). */
  aliases?: string[];
  severity: string;
  /** Highest-version CVSS base score from OSV (v4 > v3.1 > v3.0, #408). */
  cvss_score?: number;
  /** Full CVSS vector string (#408); omitted when OSV carried only a numeric score or none. */
  cvss_vector?: string;
  /** CVSS specification version ("3.0", "3.1", "4.0", #408). */
  cvss_version?: string;
  purl: string;
  summary: string;
  fixed_version: string;
  source_file: string;
  discovered_at: string;
  /**
   * "osv" when osv.dev reported the finding, else the name of the advisory
   * feed (ADVISORY_SOURCES) that decided it. Absent from older servers.
   */
  advisory_source?: string;
  /** The feed's status vocabulary; omitted for osv.dev findings. */
  advisory_status?: AdvisoryStatus;
  /** Where in the image the feed locates the vulnerable file. */
  advisory_components?: AdvisoryComponent[];
  vex_status?: string;
  /**
   * Effective VEX statement detail (#335): the API returns exactly one row
   * per (vuln_id, purl); the newest statement wins. Omitted when no VEX
   * statement covers the pair.
   */
  vex_justification?: string;
  vex_timestamp?: string;
  vex_statement_id?: string;
  vex_author?: string;
  vex_tooling?: string;
  /** Weakness classes of the flaw (#409), from OSV database_specific.cwe_ids,
   *  sorted; absent for findings without CWEs. */
  cwe_ids?: string[];
  /** The winning statement's remediation plan (#413); omitted when the
   *  statement carries none. */
  vex_action_statement?: string;
  /** The winning statement's impact note (#413); omitted when absent. */
  vex_impact_statement?: string;
  /** RFC 3339 time the action statement was issued (#413); omitted for
   *  statements ingested before migration 036. */
  vex_action_statement_timestamp?: string;
  /** "sbom": the winning statement is scoped to this SBOM; unscoped
   *  statements never apply, so this is the only value (#350). */
  vex_scope?: 'sbom';
  /**
   * On project-level listings only (#398): how many of the project's SBOMs
   * carry this (vuln_id, purl) pair. Absent on per-SBOM listings.
   */
  affected_sboms?: number;
  /**
   * How the affected package is pulled in: 'root', 'direct', 'transitive'
   * or 'unknown' (no relationship graph, or ingested before depths were
   * recorded). `dependency_depth` is the shortest path length from the
   * described product; absent when unknown.
   */
  dependency_scope: DependencyScope;
  dependency_depth?: number;
  /** Reason when scope is unknown (e.g. "no-dependency-graph"). */
  scope_reason?: string;
  /** Reachability evidence (#535): 'reachable', 'not_reachable', or 'unknown'. */
  reachability?: 'reachable' | 'not_reachable' | 'unknown' | string;
  evidence_source?: string;
  evidence_ref?: string;
  evidence_at?: string;
  /**
   * Whether public exploit code exists for the finding's CVE (matched by
   * vuln_id or any alias): a Nuclei template, a Metasploit module or an
   * Exploit-DB entry. `exploit_sources` names the sources in that order and
   * `exploits` links each one; both are absent when none is known.
   * Always sent by current gateways; optional for older ones.
   */
  exploit_available?: boolean;
  exploit_sources?: ExploitSource[];
  exploits?: ExploitRef[];
  /** CISA KEV catalogue status and metadata (#410). */
  kev_listed?: boolean;
  kev_date_added?: string;
  kev_due_date?: string;
  kev_ransomware?: boolean;
  kev_required_action?: string;
  kev_sources?: string[];
  /**
   * FIRST EPSS score of the finding's CVE (#64): the probability (0-1) that
   * it is exploited in the wild within the next 30 days, matched by vuln_id
   * or any alias (the highest wins). `epss_percentile` ranks it among all
   * scored CVEs (0-1), `epss_date` is the score day (YYYY-MM-DD) and
   * `epss_model_version` the EPSS model that produced it: scores of
   * different models are not comparable. All four are absent for a finding
   * without a score, never 0; `getEpssStatus` tells whether scores are
   * loaded at all.
   */
  epss_score?: number;
  epss_percentile?: number;
  epss_date?: string;
  epss_model_version?: string;
  /** Image digest when finding is in a container image (#457). */
  image_digest?: string;
  /** Remediation SLA fields derived at query time (#411). */
  sla_status?: RemediationStatus;
  due_date?: string;
  days_remaining?: number;
}

export type RemediationStatus =
  | 'open'
  | 'in_progress'
  | 'mitigated'
  | 'fixed'
  | 'not_affected'
  | 'overdue';

export interface RemediationPolicy {
  description?: string;
  sla_days: {
    critical: number;
    high: number;
    medium: number;
    low: number;
  };
  kev_overrides_sla: boolean;
  clock_starts_at: string;
  paused_by_vex_status: string[];
  under_investigation_grace_days: number;
}

/** One image item in the container images list (#457). */
export interface ImageListItem {
  image_ref: string;
  digest: string;
  sbom_count: number;
  worst_severity: string;
  first_seen_at: string;
  last_seen_at: string;
}

/** One SBOM associated with a container image (#457). */
export interface ImageSBOM {
  sbom_id: string;
  source_file: string;
  document_name: string;
  document_version?: string;
  image_ref?: string;
  origin?: string;
  cluster?: string;
  namespace?: string;
  project?: string;
  workload_kind?: string;
  workload_name?: string;
  workload_uid?: string;
  ingested_at: string;
}

/** Image details and list of SBOMs for an image digest (#457). */
export interface ImageDetail {
  digest: string;
  sboms: ImageSBOM[];
  total: number;
  page: number;
  page_size: number;
}

/** Per-source CISA KEV catalogue sync status (#410). */
export interface KEVSourceStatus {
  source: string;
  state: 'ok' | 'sync_failed' | 'missing' | 'disabled' | string;
  catalog_version?: string;
  date_released?: string;
  entry_count: number;
  last_attempt_at?: string;
  last_success_at?: string;
  last_result?: 'loaded' | 'unchanged' | 'failed' | 'skipped' | string;
  last_error?: string;
}

/** Returned by GET /api/v1/kev/status (#410). */
export interface KEVStatusResponse {
  enabled: boolean;
  state: 'ok' | 'sync_failed' | 'missing' | 'disabled' | string;
  sources: KEVSourceStatus[];
}

/** ReachabilitySummary is returned by POST /api/v1/sboms/{id}/evidence (#535). */
export interface ReachabilitySummary {
  sbom_id: string;
  tool: string;
  ref?: string;
  total_findings: number;
  reachable: number;
  not_reachable: number;
  timestamp: string;
}

export type ExploitSource = 'nuclei' | 'metasploit' | 'exploitdb';

/** One piece of public exploit code for a finding's CVE. */
export interface ExploitRef {
  source: ExploitSource;
  /** Template path (nuclei), module name (metasploit) or EDB-ID (exploitdb). */
  ref: string;
  /** Public page of the exploit. */
  url: string;
  title?: string;
}

export type DependencyScope = 'root' | 'direct' | 'transitive' | 'unknown';

export interface DependencyNode {
  index: number;
  spdx_id: string;
  name: string;
  version: string;
  purl: string;
  license: string;
  /** Where `license` came from, or why it is unknown (see shared/license-source.ts). */
  license_source?: string;
  children: number[];
  dependency_scope: DependencyScope;
  dependency_depth?: number;
}

export interface LicenseSourceItem {
  source: string;
  origin: string;
  modifiers: string[];
  resolved: boolean;
  package_count: number;
  sbom_count: number;
  examples: string[];
}

export interface LicenseComplianceItem {
  license_id: string;
  category: string;
  package_count: number;
  sbom_count: number;
  non_compliant_packages?: string[];
  exempted_packages?: string[];
  exemption_reason?: string;
  affected_sboms?: LicenseAffectedSBOM[];
}

export interface LicenseAffectedSBOM {
  sbom_id: string;
  document_name: string;
}

export interface LicenseDiscrepancyItem {
  sbom_id: string;
  document_name?: string;
  project?: string;
  cluster?: string;
  namespace?: string;
  package_name: string;
  package_version: string;
  purl?: string;
  declared_license: string;
  discovered_license: string;
  source?: string;
}

export interface VEXStatementItem {
  vex_id: string;
  document_id: string;
  source_file: string;
  /** SBOM the statement is scoped to (#350); absent = global. */
  sbom_id?: string;
  product_purl: string;
  /** The id the VEX author used. */
  vuln_id: string;
  /** CVE of the flaw (#412): vuln_id itself or looked up from matching findings. */
  cve_id?: string;
  /** Other names of the flaw according to the findings it matches (#412). */
  aliases?: string[];
  status: string;
  justification: string;
  impact_statement?: string;
  action_statement?: string;
  vex_timestamp: string;
  ingested_at: string;
  /** Provenance (#334); omitted by the API when the document has none. */
  author?: string;
  role?: string;
  tooling?: string;
  status_notes?: string;
  affected_sboms?: VEXAffectedSBOM[];
}

export interface VEXAffectedSBOM {
  sbom_id: string;
  document_name: string;
}

export interface SBOMDetail {
  sbom_id: string;
  source_file: string;
  spdx_version: string;
  document_name: string;
  /** Version of the described product; omitted when the document states none. */
  document_version?: string;
  package_count: number;
  vuln_count: number;
  ingested_at: string;
  /** Source attribution (#332); omitted by the API when unknown. */
  source_repo?: string;
  source_ref?: string;
  /** Ownership and provenance dimensions (#177, #455); omitted when unset. */
  cluster?: string;
  namespace?: string;
  project?: string;
  origin?: string;
  /** Workload identity (#458); omitted when unset. */
  workload_kind?: string;
  workload_name?: string;
  workload_uid?: string;
  critical_vulns: number;
  high_vulns: number;
  medium_vulns: number;
  low_vulns: number;
  scope_breakdown?: ScopeBreakdown;
  /** Quality evaluation score (0-100) and deduction flags (#537). */
  quality_score?: number;
  quality_flags?: string[];
  /** Image reference and digest (#457). */
  image_ref?: string;
  image_digest?: string;
}

export interface ToolQualitySummary {
  tool: string;
  count: number;
  avg_score: number;
}

export interface QualityStatsResponse {
  average_score: number;
  total_evaluated: number;
  low_quality_count: number;
  tools: ToolQualitySummary[];
  score_distribution: Record<string, number>;
}

/** Where vulnerability data comes from (GET /osv/status, #547). */
export type OSVMode = 'remote' | 'local';

/**
 * Local snapshot state, most severe first. Empty in remote mode.
 * missing: no snapshot yet; sync_failed: the last sync failed and an older
 * snapshot is in use; stale: older than max_age_seconds; incomplete: the
 * last refresh could not evaluate every package.
 */
export type OSVState = 'missing' | 'sync_failed' | 'stale' | 'incomplete' | 'ok';

export interface OSVStatus {
  mode: OSVMode;
  state?: OSVState;
  snapshot?: {
    id: string;
    created_at: string;
    global: boolean;
    ecosystems: string[];
    records: number;
  };
  sync?: {
    last_attempt_at: string;
    last_result: 'updated' | 'unchanged' | 'failed';
    last_error?: string;
    last_success_at?: string;
    last_updated_at?: string;
  };
  age_seconds?: number;
  max_age_seconds?: number;
  stale: boolean;
  /** Counts only: the status never names a package. */
  coverage?: {
    at: string;
    snapshot_id: string;
    checked: number;
    incomplete: number;
    reasons: Record<string, number>;
    missing_ecosystems: string[];
  };
}

export interface SBOMLicenseBreakdownItem {
  license_id: string;
  category: string;
  package_count: number;
  packages: string[];
  exempted_packages?: string[];
  exemption_reason?: string;
  /** Package name → dependency scope; names absent are unknown. */
  package_scopes?: Record<string, DependencyScope>;
}

export interface ProjectLicenseViolation {
  sbom_id: string;
  source_file: string;
  document_name: string;
  copyleft_count: number;
  /** Declared licenses that are not on the policy allow-list. */
  unapproved_count: number;
  unknown_count: number;
  violating_licenses: string[];
  non_compliant_packages: string[];
  package_scopes?: Record<string, DependencyScope>;
}

/**
 * GET /projects/license-compliance?summary=true: a ProjectLicenseViolation
 * with the package lists reduced to counts. Root packages and packages without
 * a recorded depth are in neither direct_count nor transitive_count.
 */
export interface ProjectLicenseViolationSummary {
  sbom_id: string;
  source_file: string;
  document_name: string;
  copyleft_count: number;
  unapproved_count: number;
  unknown_count: number;
  violating_licenses: string[];
  non_compliant_package_count: number;
  direct_count: number;
  transitive_count: number;
}

export interface AffectedProject {
  sbom_id: string;
  source_file: string;
  document_name: string;
  /** Ownership of the SBOM (#459); '' when the instance has none. */
  cluster: string;
  namespace: string;
  /** Workload identity (#458); omitted when unset. */
  workload_kind?: string;
  workload_name?: string;
  workload_uid?: string;
  purl: string;
  package_name: string;
  version: string;
  severity: string;
  vex_status?: string;
  /** Equivalent to `dependency_scope === 'direct'`; kept for older clients. */
  is_direct: boolean;
  dependency_scope: DependencyScope;
  dependency_depth?: number;
}

export interface DependencyStatsItem {
  package_name: string;
  purl: string;
  project_count: number;
  versions: string[];
  vuln_count: number;
}

export interface DependencyStatsResponse {
  total_unique_deps: number;
  top_dependencies: DependencyStatsItem[];
}

export interface VersionSkewDetail {
  version: string;
  project_count: number;
  projects: string[];
}

export interface VersionSkewItem {
  package_name: string;
  purl: string;
  version_count: number;
  project_count: number;
  is_direct_in_count: number;
  versions: VersionSkewDetail[];
}

export interface VersionSkewResponse {
  total_skewed_packages: number;
  items: VersionSkewItem[];
  page: number;
  page_size: number;
}

export interface LicenseExceptionsFile {
  version: string;
  lastUpdated: string;
  description?: string;
  blanketExceptions: BlanketException[];
  exceptions: LicenseException[];
}

export interface BlanketException {
  id: string;
  license: string;
  status: string;
  approvedDate: string;
  scope?: string;
  comment?: string;
}

export interface LicenseException {
  id: string;
  package: string;
  license: string;
  project?: string;
  status: string;
  approvedDate: string;
  scope?: string;
  results?: string;
  comment?: string;
}

export interface DependencySearchProject {
  project_name: string;
  version: string;
  sbom_id: string;
}

export interface DependencySearchResult {
  package_name: string;
  purl: string;
  project_count: number;
  versions: string[];
  projects: DependencySearchProject[];
}

export interface DependencySearchResponse {
  total_results: number;
  items: DependencySearchResult[];
  page: number;
  page_size: number;
  query: string;
}

export interface PackageDetailResponse {
  package_name: string;
  total_projects: number;
  projects: DependencySearchProject[];
  page: number;
  page_size: number;
}

export interface ProjectListItem {
  project_name: string;
  sbom_count: number;
  /**
   * De-duplicated across the project's SBOMs (#398): a component shipped in
   * every version counts once, as does a (vuln_id, purl) pair. These are the
   * project's numbers, not the sum of its versions' numbers.
   */
  package_count: number;
  vuln_count: number;
  latest_ingested: string;
  latest_sbom_id: string;
  /**
   * Grouping labels across this project's SBOMs (#357).
   *
   * A tag labels a project, it does not stand in for one: a project with
   * three SBOMs is still listed once under its own name and merely carries
   * the groupings those SBOMs arrived with.
   */
  tags: string[];
  /**
   * The product this project belongs to, resolved by the API (explicit
   * config first, then repository owner, document name, purl, supplier).
   * Omitted when it has none.
   */
  parent?: string;
  /** How parent was resolved: config, explicit, tag, repo, document, purl, supplier. */
  parent_source?: ParentSource;
}

export type ParentSource = 'config' | 'explicit' | 'tag' | 'repo' | 'document' | 'purl' | 'supplier';

/**
 * One row of GET /api/v1/projects?group_by=parent: a parent with its member
 * projects, or a project that belongs to no parent (a group of one).
 *
 * package_count and vuln_count are de-duplicated across all SBOMs of all
 * members, so they are not the sum of the members' counts.
 */
export interface ProjectGroupItem {
  name: string;
  /** The parent is itself a project (has its own SBOMs), not only a label. */
  is_project: boolean;
  project_count: number;
  sbom_count: number;
  package_count: number;
  vuln_count: number;
  latest_ingested: string;
  tags: string[];
  /** Distinct parent_source values of the members: why they were grouped. */
  sources: ParentSource[];
  /** The owner the automatic grouping used, e.g. "argoproj". */
  owner?: string;
  /** The parent project first when it is one, then the others by name. */
  members: ProjectListItem[];
}

/**
 * One project as a unit, from GET /api/v1/projects/{name} (#398). Mirrors
 * ClusterStats / NamespaceStats so the drill-downs share components.
 */
export interface ProjectDetail {
  project_name: string;
  tags: string[];
  /**
   * Tags that are themselves project names — the parents. A bucket laid out
   * {parent}/{subproject}/… with INGEST_PATH_LAYOUT="tag/project" gives every
   * sub-project its parent as a tag; these render as links up the tree.
   */
  parents: string[];
  /** Other projects tagged with this project's name — its sub-projects. */
  related_project_count: number;

  sbom_count: number;
  package_count: number;
  vuln_count: number;
  critical_vulns: number;
  high_vulns: number;
  medium_vulns: number;
  low_vulns: number;
  overdue_count?: number;
  due_within_7d_count?: number;
  /** Distinct KEV-listed findings in this project (#410). */
  kev_count?: number;
  scope_breakdown?: ScopeBreakdown;

  latest_ingested?: string;
  latest_version?: string;
  latest_sbom_id?: string;
  source_repo?: string;

  /** Where the project is deployed; empty on a catalogue instance. */
  clusters: string[];
  namespaces: string[];
  license_breakdown: Record<string, number>;

  /** The resolved parent (product) of this project; see ProjectListItem. */
  parent?: string;
  parent_source?: ParentSource;
  /** The owner the automatic grouping used, e.g. "argoproj". */
  parent_owner?: string;
  /** Projects whose resolved parent is this project. */
  children: string[];
}

/** One distinct component across a project's SBOMs (#398). */
export interface ProjectPackageItem {
  name: string;
  version: string;
  purl?: string;
  /** How many of the project's SBOMs ship this component. */
  sbom_count: number;
  /** Distinct vulnerability ids known against it within the project. */
  vuln_count: number;
}

/**
 * One grouping label and its reach, from GET /api/v1/tags.
 *
 * Fetched rather than hard-coded so the UI renders whichever groupings an
 * instance actually uses — a fixed list would be wrong everywhere but the one
 * deployment it was written for.
 */
export interface TagListItem {
  tag: string;
  sbom_count: number;
  /** Distinct projects carrying the tag; the number a grouping is really about. */
  project_count: number;
  /**
   * The tag is also a project name (#398) — a parent whose children carry
   * it. Rendered as a link to the parent rather than as a plain filter chip.
   */
  is_project: boolean;
}

/**
 * Origin values in use with counts (#455).
 */
export interface OriginItem {
  origin: string;
  sbom_count: number;
}

export interface GlobalSearchPackage {
  package_name: string;
  purl: string;
  project_count: number;
}

export interface GlobalSearchProject {
  project_name: string;
  sbom_count: number;
  latest_sbom_id: string;
}

export interface GlobalSearchVulnerability {
  vuln_id: string;
  /** CVE of the finding when one exists (#412): vuln_id itself or a CVE alias. */
  cve_id?: string;
  /** Other OSV ids of the same flaw (GHSA <-> CVE <-> GO-…), sorted (#412). */
  aliases?: string[];
  /** Weakness classes of the flaw (#409), sorted; absent when none are known. */
  cwe_ids?: string[];
  severity: string;
  summary: string;
  affected_sboms: number;
}

export interface GlobalSearchLicense {
  license_id: string;
  category: string;
  sbom_count: number;
}

export interface GlobalSearchResponse {
  query: string;
  packages: GlobalSearchPackage[];
  total_packages: number;
  projects: GlobalSearchProject[];
  total_projects: number;
  vulnerabilities: GlobalSearchVulnerability[];
  total_vulnerabilities: number;
  licenses: GlobalSearchLicense[];
  total_licenses: number;
}

/**
 * Ownership views (#131 cluster, #138 namespace, #57 project).
 *
 * An empty `name` is not missing data — it is the column DEFAULT '' for an SBOM
 * that was ingested without that dimension configured. The UI renders it as
 * "(unassigned)".
 */
export interface FleetProject {
  name: string;
  sbom_count: number;
  vuln_count: number;
  last_ingested?: string;
}

export interface FleetNamespace {
  name: string;
  sbom_count: number;
  vuln_count: number;
  projects: FleetProject[];
}

export interface FleetCluster {
  name: string;
  sbom_count: number;
  vuln_count: number;
  namespaces: FleetNamespace[];
}

/**
 * Ownership filters of the vulnerability listing, its CSV export, the
 * dashboard and affected-projects (#459). Each value may be comma-separated:
 * OR within one field, AND across fields.
 */
export interface OwnerFilter {
  cluster?: string;
  namespace?: string;
  project?: string;
  parent?: string;
  tag?: string;
  origin?: string;
}

/**
 * Filters of the finding listings: the ownership slice plus
 * `exploit: 'available'`, which keeps only findings with public exploit code.
 */
export interface VulnListFilter extends OwnerFilter {
  exploit?: 'available' | '';
  source?: 'private' | 'osv' | string;
  min_cvss?: number;
  sort?: 'severity' | 'cvss_score' | 'epss_score' | '';
  status?: RemediationStatus | '';
  /** When true, keep only findings listed in the CISA KEV catalogue (#410). */
  kev?: boolean;
}

export interface ClusterListItem {
  name: string;
  sbom_count: number;
  package_count: number;
  vuln_count: number;
  last_ingested?: string;
}

export interface ClusterStats {
  cluster: string;
  total_sboms: number;
  total_packages: number;
  total_vulnerabilities: number;
  critical_vulns: number;
  high_vulns: number;
  medium_vulns: number;
  low_vulns: number;
  license_breakdown: Record<string, number>;
  last_ingested?: string;
}

export interface NamespaceListItem {
  name: string;
  cluster?: string;
  cluster_count: number;
  sbom_count: number;
  package_count: number;
  vuln_count: number;
  last_ingested?: string;
}

export interface NamespaceStats {
  namespace: string;
  cluster?: string;
  clusters: string[];
  total_sboms: number;
  total_packages: number;
  total_vulnerabilities: number;
  critical_vulns: number;
  high_vulns: number;
  medium_vulns: number;
  low_vulns: number;
  license_breakdown: Record<string, number>;
  last_ingested?: string;
}

/**
 * Returned by GET /api/v1/epss/status (#64): whether EPSS scores are loaded,
 * so "not loaded" is told apart from "this CVE has no score".
 */
export interface EPSSStatusResponse {
  /**
   * `ok`, `missing` (no scores stored yet), `sync_failed` (the last sync
   * failed; a stored day is still served) or `disabled` (SKIP_EPSS=true).
   */
  state: 'ok' | 'missing' | 'sync_failed' | 'disabled';
  /** The day served on findings; absent (count 0) when none is stored. */
  score_date?: string;
  model_version?: string;
  score_count: number;
  /** Newest sync: `loaded`, `unchanged`, `failed` or `skipped`. */
  last_result?: 'loaded' | 'unchanged' | 'failed' | 'skipped';
  /** RFC 3339 UTC. */
  last_attempt_at?: string;
  /** Newest loaded or unchanged sync, RFC 3339 UTC. */
  last_success_at?: string;
  /** Set when the newest sync failed. */
  last_error?: string;
}
