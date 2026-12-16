package dto

import "time"

// DashboardStats is the response DTO for the /api/v1/stats/dashboard endpoint.
// SeverityCounts is one severity breakdown; ScopeBreakdown maps a dependency
// scope (root/direct/transitive/unknown) to the counts of findings in that
// scope, so a reader can tell the CVEs in packages the project pulls in
// itself from the ones buried deep in the tree.
type SeverityCounts struct {
	Total    uint64 `json:"total"`
	Critical uint64 `json:"critical"`
	High     uint64 `json:"high"`
	Medium   uint64 `json:"medium"`
	Low      uint64 `json:"low"`
}

// Add counts one severity bucket of n findings.
func (c *SeverityCounts) Add(severity string, n uint64) {
	c.Total += n
	switch severity {
	case "CRITICAL":
		c.Critical += n
	case "HIGH":
		c.High += n
	case "MEDIUM":
		c.Medium += n
	case "LOW":
		c.Low += n
	}
}

type DashboardStats struct {
	TotalSBOMs               uint64 `json:"total_sboms"`
	TotalPackages            uint64 `json:"total_packages"`
	TotalVulnerabilities     uint64 `json:"total_vulnerabilities"`
	EffectiveVulnerabilities uint64 `json:"effective_vulnerabilities"`
	SuppressedByVEX          uint64 `json:"suppressed_by_vex"`
	CriticalVulns            uint64 `json:"critical_vulns"`
	HighVulns                uint64 `json:"high_vulns"`
	MediumVulns              uint64 `json:"medium_vulns"`
	LowVulns                 uint64 `json:"low_vulns"`
	// Remediation SLA counters derived at query time from remediation-policy.json (#411).
	OverdueCount     uint64 `json:"overdue_count"`
	DueWithin7DCount uint64 `json:"due_within_7d_count"`
	// ScopeBreakdown splits the same findings by dependency scope.
	ScopeBreakdown       map[string]SeverityCounts `json:"scope_breakdown,omitempty"`
	LicenseBreakdown     map[string]uint64         `json:"license_breakdown"`
	ExemptedPackages     uint64                    `json:"exempted_packages"`
	TotalVEXStatements   uint64                    `json:"total_vex_statements"`
	LastCVERefresh       string                    `json:"last_cve_refresh,omitempty"`
	NewVulnsSinceRefresh uint64                    `json:"new_vulns_since_refresh"`
	ArchivedReposCount   uint64                    `json:"archived_repos_count"`
	// LowQualitySBOMs is the count of SBOMs with quality score < 60 (#537).
	LowQualitySBOMs uint64 `json:"low_quality_sboms"`
	// AverageQualityScore is the average quality score across all SBOMs (#537).
	AverageQualityScore float64 `json:"average_quality_score"`
	// OriginBreakdown splits the estate's SBOMs by how they were produced (#455).
	OriginBreakdown map[string]uint64 `json:"origin_breakdown,omitempty"`
	// KEVCount is the number of findings listed in the KEV catalogue (#410).
	KEVCount uint64 `json:"kev_count"`
}

// SBOMListItem is the response DTO for listing SBOMs.
type SBOMListItem struct {
	SBOMID       string `json:"sbom_id"`
	SourceFile   string `json:"source_file"`
	SPDXVersion  string `json:"spdx_version"`
	DocumentName string `json:"document_name"`
	// DocumentVersion is the described product's version ('' = unknown).
	DocumentVersion  string `json:"document_version,omitempty"`
	PackageCount     uint64 `json:"package_count"`
	VulnCount        uint64 `json:"vuln_count"`
	CryptoInspected  bool   `json:"crypto_inspected"`
	CryptoAssetCount uint64 `json:"crypto_asset_count"`
	IngestedAt       string `json:"ingested_at"`
	SourceRepo       string `json:"source_repo,omitempty"`
	SourceRef        string `json:"source_ref,omitempty"`
	ImageRef         string `json:"image_ref,omitempty"`
	ImageDigest      string `json:"image_digest,omitempty"`
	// Ownership dimensions (#177, #455). Completes the list contract before the
	// v1.0 freeze: the detail view and the cluster endpoints already expose
	// these, so a client could not tell which cluster/namespace/project a
	// listed SBOM belongs to without a second request per row. All four
	// default to '' and are omitted when unset (single-instance deployments).
	Cluster      string `json:"cluster,omitempty"`
	Namespace    string `json:"namespace,omitempty"`
	Project      string `json:"project,omitempty"`
	Origin       string `json:"origin,omitempty"`
	WorkloadKind string `json:"workload_kind,omitempty"`
	WorkloadName string `json:"workload_name,omitempty"`
	WorkloadUID  string `json:"workload_uid,omitempty"`
	// UploadedBy (#456) records which named API key uploaded the document.
	UploadedBy string `json:"uploaded_by,omitempty"`
	// QualityScore (0-100) measures document completeness (#537).
	QualityScore uint8 `json:"quality_score"`
	// QualityFlags lists reasons for quality deductions (#537).
	QualityFlags []string `json:"quality_flags,omitempty"`
}

type ImageListItem struct {
	ImageRef      string `json:"image_ref"`
	Digest        string `json:"digest"`
	SBOMCount     uint64 `json:"sbom_count"`
	WorstSeverity string `json:"worst_severity"`
	FirstSeenAt   string `json:"first_seen_at"`
	LastSeenAt    string `json:"last_seen_at"`
}

type ImageSBOM struct {
	SBOMID          string `json:"sbom_id"`
	SourceFile      string `json:"source_file"`
	DocumentName    string `json:"document_name"`
	DocumentVersion string `json:"document_version,omitempty"`
	ImageRef        string `json:"image_ref,omitempty"`
	Origin          string `json:"origin,omitempty"`
	Cluster         string `json:"cluster,omitempty"`
	Namespace       string `json:"namespace,omitempty"`
	Project         string `json:"project,omitempty"`
	WorkloadKind    string `json:"workload_kind,omitempty"`
	WorkloadName    string `json:"workload_name,omitempty"`
	WorkloadUID     string `json:"workload_uid,omitempty"`
	IngestedAt      string `json:"ingested_at"`
}

type ImageDetail struct {
	Digest   string      `json:"digest"`
	SBOMs    []ImageSBOM `json:"sboms"`
	Total    uint64      `json:"total"`
	Page     uint64      `json:"page"`
	PageSize uint64      `json:"page_size"`
}

// PaginatedResponse wraps any list response with pagination metadata.
type PaginatedResponse[T any] struct {
	Data     []T    `json:"data"`
	Total    uint64 `json:"total"`
	Page     uint64 `json:"page"`
	PageSize uint64 `json:"page_size"`
}

// AdvisoryComponent is one component entry of an advisory-feed finding.
type AdvisoryComponent struct {
	PURL         string `json:"purl,omitempty"`
	Location     string `json:"location,omitempty"`
	Architecture string `json:"architecture,omitempty"`
}

// VulnerabilityListItem is the response DTO for listing vulnerabilities.
type VulnerabilityListItem struct {
	VulnID string `json:"vuln_id"`
	// CVEID (#412) is the CVE identifier of the finding: VulnID when that is
	// a CVE, else the first CVE among Aliases. For Go, npm, PyPI and most
	// other ecosystems OSV's primary id is GHSA-/GO-/PYSEC-… and the CVE is
	// only an alias. Omitted when the finding has no CVE.
	CVEID string `json:"cve_id,omitempty"`
	// Aliases are the OSV alias ids of VulnID (GHSA <-> CVE <-> GO-…),
	// sorted. Omitted when OSV lists none.
	Aliases []string `json:"aliases,omitempty"`
	// CWEIDs are the weakness classes of the flaw (#409), from OSV
	// database_specific.cwe_ids, sorted. Omitted for findings without CWEs
	// (e.g. NVD-sourced entries that list none).
	CWEIDs   []string `json:"cwe_ids,omitempty"`
	Severity string   `json:"severity"`
	// CVSSScore, CVSSVector, and CVSSVersion carry the highest-version CVSS
	// rating from OSV (v4 > v3.1 > v3.0, #408). Omitted when unknown.
	CVSSScore    float32 `json:"cvss_score,omitempty"`
	CVSSVector   string  `json:"cvss_vector,omitempty"`
	CVSSVersion  string  `json:"cvss_version,omitempty"`
	PURL         string  `json:"purl"`
	Summary      string  `json:"summary"`
	FixedVersion string  `json:"fixed_version"`
	SourceFile   string  `json:"source_file"`
	DiscoveredAt string  `json:"discovered_at"`

	// AdvisorySource is "osv" when osv.dev reported the finding, else the
	// name of the ADVISORY_SOURCES feed that decided it.
	AdvisorySource string `json:"advisory_source"`
	// AdvisoryStatus is the feed's status vocabulary for the finding:
	// affected, under_investigation, pending_upstream_fix, fix_not_planned
	// or not_affected. Omitted for an osv.dev finding.
	AdvisoryStatus string `json:"advisory_status,omitempty"`
	// AdvisoryComponents says where in the image the feed locates the
	// vulnerable file. Omitted when the feed does not say.
	AdvisoryComponents []AdvisoryComponent `json:"advisory_components,omitempty"`

	VEXStatus string `json:"vex_status,omitempty"`
	// Effective VEX statement detail (#335): exactly one row per
	// (vuln_id, purl) is returned; the statement with the newest
	// vex_timestamp wins (OpenVEX conflict rule). All fields are omitted
	// when no VEX statement covers the pair.
	VEXJustification string `json:"vex_justification,omitempty"`
	VEXTimestamp     string `json:"vex_timestamp,omitempty"`
	VEXStatementID   string `json:"vex_statement_id,omitempty"`
	VEXAuthor        string `json:"vex_author,omitempty"`
	VEXTooling       string `json:"vex_tooling,omitempty"`
	// Remediation record (#413): the winning statement's action statement —
	// "we know, here is what we do about it" — and its impact note. Omitted
	// when the statement carries none.
	VEXActionStatement string `json:"vex_action_statement,omitempty"`
	VEXImpactStatement string `json:"vex_impact_statement,omitempty"`
	// VEXActionStatementTimestamp (#413) is when the action statement was
	// issued (OpenVEX action_statement_timestamp). Omitted for statements
	// ingested before migration 033, which store the zero time.
	VEXActionStatementTimestamp string `json:"vex_action_statement_timestamp,omitempty"`
	// VEXScope (#350): "sbom" when the winning statement is scoped to this
	// SBOM, "global" for unscoped legacy statements. Omitted without VEX.
	VEXScope string `json:"vex_scope,omitempty"`
	// AffectedSBOMs (#398) is set only on project-level listings: how many of
	// the project's SBOMs carry this (vuln_id, purl) pair. Omitted on
	// per-SBOM listings where it would always be 1.
	AffectedSBOMs uint64 `json:"affected_sboms,omitempty"`
	// DependencyScope says how the affected package is pulled in: "root",
	// "direct", "transitive" or "unknown" (no relationship graph, or ingested
	// before depths were recorded). DependencyDepth is the shortest path
	// length from the described product (0 root, 1 direct, ≥2 transitive);
	// omitted when unknown. On project-level listings both describe the
	// SBOM where the package is nearest to the root.
	DependencyScope string  `json:"dependency_scope"`
	DependencyDepth *uint16 `json:"dependency_depth,omitempty"`
	// ScopeReason explains why dependency_scope is "unknown" (e.g. "no-dependency-graph", #537).
	ScopeReason string `json:"scope_reason,omitempty"`

	// Reachability evidence (#535): "reachable", "not_reachable", or "unknown".
	Reachability   string `json:"reachability,omitempty"`
	EvidenceSource string `json:"evidence_source,omitempty"`
	EvidenceRef    string `json:"evidence_ref,omitempty"`
	EvidenceAt     string `json:"evidence_at,omitempty"`

	// ExploitAvailable says whether public exploit code exists for the
	// finding's CVE (matched by vuln_id or any alias): a Nuclei template, a
	// Metasploit module or an Exploit-DB entry. ExploitSources names the
	// sources in that order, Exploits links each one; both are omitted when
	// none is known.
	ExploitAvailable bool         `json:"exploit_available"`
	ExploitSources   []string     `json:"exploit_sources,omitempty"`
	Exploits         []ExploitRef `json:"exploits,omitempty"`

	// Remediation SLA fields derived at query time from remediation-policy.json (#411).
	// Named sla_status to avoid colliding with the CSV export's remediation_status
	// column, which carries the VEX status.
	SLAStatus     string `json:"sla_status,omitempty"`
	DueDate       string `json:"due_date,omitempty"`
	DaysRemaining *int   `json:"days_remaining,omitempty"`

	// KEVListed reports whether the finding's CVE (matched by vuln_id or any
	// alias) appears in the CISA Known Exploited Vulnerabilities catalogue (#410).
	// KEVDateAdded, KEVDueDate, KEVRansomware, KEVRequiredAction, and KEVSources
	// are populated when KEVListed is true and omitted otherwise.
	KEVListed         bool     `json:"kev_listed"`
	KEVDateAdded      string   `json:"kev_date_added,omitempty"`
	KEVDueDate        string   `json:"kev_due_date,omitempty"`
	KEVRansomware     bool     `json:"kev_ransomware,omitempty"`
	KEVRequiredAction string   `json:"kev_required_action,omitempty"`
	KEVSources        []string `json:"kev_sources,omitempty"`

	// EPSSScore is FIRST's probability (0-1) that the finding's CVE is
	// exploited in the wild within the next 30 days, EPSSPercentile ranks it
	// among all scored CVEs, EPSSDate is the score day and EPSSModelVersion
	// the EPSS model that produced it: scores of different models are not
	// comparable (#64). Matched by vuln_id or any alias; the highest score
	// wins. All four are omitted for a finding without a score, so
	// "unscored" stays apart from 0. GET /api/v1/epss/status tells whether
	// scores are loaded at all.
	EPSSScore        *float32 `json:"epss_score,omitempty"`
	EPSSPercentile   *float32 `json:"epss_percentile,omitempty"`
	EPSSDate         string   `json:"epss_date,omitempty"`
	EPSSModelVersion string   `json:"epss_model_version,omitempty"`
}

// EPSSStatusResponse is returned by GET /api/v1/epss/status (#64): whether
// EPSS scores are loaded, so a client can tell "not loaded" from "this CVE
// has no score".
type EPSSStatusResponse struct {
	// State is ok (scores loaded, last sync fine), missing (no scores
	// stored yet), sync_failed (the last sync failed; the stored day, if
	// any, is still served) or disabled (SKIP_EPSS=true).
	State string `json:"state"`
	// ScoreDate, ModelVersion and ScoreCount describe the day served on
	// findings; omitted (count 0) when none is stored.
	ScoreDate    string `json:"score_date,omitempty"`
	ModelVersion string `json:"model_version,omitempty"`
	ScoreCount   uint64 `json:"score_count"`
	// LastResult (loaded, unchanged, failed or skipped) and LastAttemptAt
	// are the newest sync; LastSuccessAt the newest loaded or unchanged
	// one. LastError is set when the newest sync failed. Times are RFC 3339
	// UTC, omitted when there is none.
	LastResult    string `json:"last_result,omitempty"`
	LastAttemptAt string `json:"last_attempt_at,omitempty"`
	LastSuccessAt string `json:"last_success_at,omitempty"`
	LastError     string `json:"last_error,omitempty"`
}

// KEVSourceStatus reports the loaded snapshot metadata and latest sync
// attempt for one KEV catalogue source (#410).
type KEVSourceStatus struct {
	Source         string `json:"source"`
	State          string `json:"state"`
	CatalogVersion string `json:"catalog_version,omitempty"`
	DateReleased   string `json:"date_released,omitempty"`
	EntryCount     uint64 `json:"entry_count"`
	LastAttemptAt  string `json:"last_attempt_at,omitempty"`
	LastSuccessAt  string `json:"last_success_at,omitempty"`
	LastResult     string `json:"last_result,omitempty"`
	LastError      string `json:"last_error,omitempty"`
}

// KEVStatusResponse is returned by GET /api/v1/kev/status (#410).
type KEVStatusResponse struct {
	Enabled bool              `json:"enabled"`
	State   string            `json:"state"`
	Sources []KEVSourceStatus `json:"sources"`
}

// ReachabilitySummary is the response returned when uploading reachability evidence (#535).
type ReachabilitySummary struct {
	SBOMID        string `json:"sbom_id"`
	Tool          string `json:"tool"`
	Ref           string `json:"ref,omitempty"`
	TotalFindings int    `json:"total_findings"`
	Reachable     int    `json:"reachable"`
	NotReachable  int    `json:"not_reachable"`
	Timestamp     string `json:"timestamp"`
}

// ExploitRef is one piece of public exploit code for a finding's CVE.
type ExploitRef struct {
	// Source is "nuclei", "metasploit" or "exploitdb".
	Source string `json:"source"`
	// Ref identifies the exploit within its source: the template path, the
	// module name or the EDB-ID.
	Ref string `json:"ref"`
	// URL is the public page of the exploit.
	URL   string `json:"url"`
	Title string `json:"title,omitempty"`
}

// DependencyNode represents a single node in the dependency tree for the UI.
type DependencyNode struct {
	Index   uint32 `json:"index"`
	SPDXID  string `json:"spdx_id"`
	Name    string `json:"name"`
	Version string `json:"version"`
	PURL    string `json:"purl"`
	License string `json:"license"`
	// LicenseSource says where License came from, or why there is none
	// (vocabulary in internal/license/source.go). Empty for SBOMs ingested
	// before it was recorded.
	LicenseSource string   `json:"license_source,omitempty"`
	Children      []uint32 `json:"children"`
	// DependencyScope / DependencyDepth: see VulnerabilityListItem.
	DependencyScope string  `json:"dependency_scope"`
	DependencyDepth *uint16 `json:"dependency_depth,omitempty"`
	// ScopeReason explains why dependency_scope is "unknown" (e.g. "no-dependency-graph", #537).
	ScopeReason string `json:"scope_reason,omitempty"`
}

// LicenseSourceItem is one row of GET /api/v1/licenses/sources: how many
// packages got their license from one source, or stayed unresolved for one
// reason.
type LicenseSourceItem struct {
	// Source is the full value, e.g. "depsdev+latest" or "not-published".
	// "unrecorded" counts packages ingested before sources were recorded.
	Source string `json:"source"`
	// Origin is Source without modifiers ("depsdev").
	Origin string `json:"origin"`
	// Modifiers are the "+"-joined suffixes ("latest", "normalized").
	Modifiers []string `json:"modifiers"`
	// Resolved is false when Source is a reason for a missing license.
	Resolved     bool   `json:"resolved"`
	PackageCount uint64 `json:"package_count"`
	SBOMCount    uint64 `json:"sbom_count"`
	// Examples are up to five of the most frequent package names.
	Examples []string `json:"examples"`
}

// LicenseComplianceItem is the response DTO for license compliance overview.
type LicenseComplianceItem struct {
	LicenseID            string                `json:"license_id"`
	Category             string                `json:"category"`
	PackageCount         uint64                `json:"package_count"`
	SBOMCount            int                   `json:"sbom_count"`
	NonCompliantPackages []string              `json:"non_compliant_packages,omitempty"`
	ExemptedPackages     []string              `json:"exempted_packages,omitempty"`
	ExemptionReason      string                `json:"exemption_reason,omitempty"`
	AffectedSBOMs        []LicenseAffectedSBOM `json:"affected_sboms,omitempty"`
}

// LicenseAffectedSBOM links a license back to the SBOMs that contain it.
type LicenseAffectedSBOM struct {
	SBOMID       string `json:"sbom_id"`
	DocumentName string `json:"document_name"`
}

// LicenseDiscrepancyItem is one item in GET /api/v1/licenses/discrepancies.
// It reports a package where the discovered license (e.g. from ClearlyDefined
// scan results) differs from the declared license. Declared license remains
// authoritative for compliance (#530).
type LicenseDiscrepancyItem struct {
	SBOMID            string `json:"sbom_id"`
	DocumentName      string `json:"document_name,omitempty"`
	Project           string `json:"project,omitempty"`
	Cluster           string `json:"cluster,omitempty"`
	Namespace         string `json:"namespace,omitempty"`
	PackageName       string `json:"package_name"`
	PackageVersion    string `json:"package_version"`
	PURL              string `json:"purl,omitempty"`
	DeclaredLicense   string `json:"declared_license"`
	DiscoveredLicense string `json:"discovered_license"`
	Source            string `json:"source,omitempty"`
}

// VEXStatementItem is the response DTO for listing VEX statements.
type VEXStatementItem struct {
	VEXID      string `json:"vex_id"`
	DocumentID string `json:"document_id"`
	SourceFile string `json:"source_file"`
	// SBOMID scopes the statement to one SBOM (#350); empty = global.
	SBOMID      string `json:"sbom_id,omitempty"`
	ProductPURL string `json:"product_purl"`
	VulnID      string `json:"vuln_id"`
	// CVEID and Aliases (#412) are looked up from the findings the statement
	// can match: the statement keeps the id its author used, these give the
	// other names of the same flaw. Omitted when no finding is known for it.
	CVEID           string   `json:"cve_id,omitempty"`
	Aliases         []string `json:"aliases,omitempty"`
	Status          string   `json:"status"`
	Justification   string   `json:"justification"`
	ImpactStatement string   `json:"impact_statement,omitempty"`
	ActionStatement string   `json:"action_statement,omitempty"`
	VEXTimestamp    string   `json:"vex_timestamp"`
	IngestedAt      string   `json:"ingested_at"`
	// Provenance (#334); omitted when the source document has none.
	Author        string            `json:"author,omitempty"`
	Role          string            `json:"role,omitempty"`
	Tooling       string            `json:"tooling,omitempty"`
	StatusNotes   string            `json:"status_notes,omitempty"`
	AffectedSBOMs []VEXAffectedSBOM `json:"affected_sboms,omitempty"`
}

// VEXAffectedSBOM links a VEX statement to an SBOM that uses the affected PURL.
type VEXAffectedSBOM struct {
	SBOMID       string `json:"sbom_id"`
	DocumentName string `json:"document_name"`
}

// SBOMDetail is the response DTO for detailed SBOM view with vulns and licenses.
type SBOMDetail struct {
	SBOMID       string `json:"sbom_id"`
	SourceFile   string `json:"source_file"`
	SPDXVersion  string `json:"spdx_version"`
	DocumentName string `json:"document_name"`
	// DocumentVersion is the described product's version ('' = unknown).
	DocumentVersion string `json:"document_version,omitempty"`
	PackageCount    uint64 `json:"package_count"`
	VulnCount       uint64 `json:"vuln_count"`
	IngestedAt      string `json:"ingested_at"`
	SourceRepo      string `json:"source_repo,omitempty"`
	SourceRef       string `json:"source_ref,omitempty"`
	ImageRef        string `json:"image_ref,omitempty"`
	ImageDigest     string `json:"image_digest,omitempty"`
	Cluster         string `json:"cluster,omitempty"`
	Namespace       string `json:"namespace,omitempty"`
	Project         string `json:"project,omitempty"`
	Origin          string `json:"origin,omitempty"`
	// UploadedBy (#456) records which named API key uploaded the document.
	UploadedBy    string `json:"uploaded_by,omitempty"`
	WorkloadKind  string `json:"workload_kind,omitempty"`
	WorkloadName  string `json:"workload_name,omitempty"`
	WorkloadUID   string `json:"workload_uid,omitempty"`
	CriticalVulns uint64 `json:"critical_vulns"`
	HighVulns     uint64 `json:"high_vulns"`
	MediumVulns   uint64 `json:"medium_vulns"`
	LowVulns      uint64 `json:"low_vulns"`
	// ScopeBreakdown splits the same findings by dependency scope.
	ScopeBreakdown map[string]SeverityCounts `json:"scope_breakdown,omitempty"`
	// QualityScore (0-100) measures document completeness (#537).
	QualityScore uint8 `json:"quality_score"`
	// QualityFlags lists reasons for quality deductions (#537).
	QualityFlags []string `json:"quality_flags,omitempty"`
}

// ToolQualitySummary summarizes quality scores for SBOMs generated by a tool (#537).
type ToolQualitySummary struct {
	ToolName            string  `json:"tool_name"`
	SBOMCount           uint64  `json:"sbom_count"`
	AverageQualityScore float64 `json:"average_quality_score"`
	LowQualityCount     uint64  `json:"low_quality_count"`
}

// QualityStatsResponse holds overall and per-tool SBOM quality metrics (#537).
type QualityStatsResponse struct {
	AverageQualityScore float64              `json:"average_quality_score"`
	TotalSBOMs          uint64               `json:"total_sboms"`
	LowQualitySBOMs     uint64               `json:"low_quality_sboms"`
	ToolSummaries       []ToolQualitySummary `json:"tool_summaries"`
}

// ProjectBadgeStats holds the vulnerability counts and license compliance stats
// used to render project README badges.
type ProjectBadgeStats struct {
	CriticalVulns uint64 `json:"critical_vulns"`
	HighVulns     uint64 `json:"high_vulns"`
	MediumVulns   uint64 `json:"medium_vulns"`
	LowVulns      uint64 `json:"low_vulns"`
	Violations    uint64 `json:"violations"`
	Unknown       uint64 `json:"unknown"`
}

// SBOMLicenseBreakdownItem is a per-SBOM license summary.
type SBOMLicenseBreakdownItem struct {
	LicenseID        string   `json:"license_id"`
	Category         string   `json:"category"`
	PackageCount     uint32   `json:"package_count"`
	Packages         []string `json:"packages"`
	ExemptedPackages []string `json:"exempted_packages,omitempty"`
	ExemptionReason  string   `json:"exemption_reason,omitempty"`
	// PackageScopes maps a package name from Packages / ExemptedPackages to
	// its dependency scope ("direct", "transitive", …). Names absent from the
	// map are unknown.
	PackageScopes map[string]string `json:"package_scopes,omitempty"`
}

// ProjectLicenseViolation represents a project that has license compliance issues.
type ProjectLicenseViolation struct {
	SBOMID               string   `json:"sbom_id"`
	SourceFile           string   `json:"source_file"`
	DocumentName         string   `json:"document_name"`
	CopyleftCount        uint64   `json:"copyleft_count"`
	UnapprovedCount      uint64   `json:"unapproved_count"`
	UnknownCount         uint64   `json:"unknown_count"`
	ViolatingLicenses    []string `json:"violating_licenses"`
	NonCompliantPackages []string `json:"non_compliant_packages"`
	// PackageScopes: see SBOMLicenseBreakdownItem.
	PackageScopes map[string]string `json:"package_scopes,omitempty"`
}

// ProjectLicenseViolationSummary is one row of
// GET /api/v1/projects/license-compliance?summary=true: a
// ProjectLicenseViolation with the package lists reduced to counts.
// NonCompliantPackageCount equals len(non_compliant_packages) of the full
// listing; packages that are neither direct nor transitive (root, or no
// recorded depth) are in neither DirectCount nor TransitiveCount.
type ProjectLicenseViolationSummary struct {
	SBOMID                   string   `json:"sbom_id"`
	SourceFile               string   `json:"source_file"`
	DocumentName             string   `json:"document_name"`
	CopyleftCount            uint64   `json:"copyleft_count"`
	UnapprovedCount          uint64   `json:"unapproved_count"`
	UnknownCount             uint64   `json:"unknown_count"`
	ViolatingLicenses        []string `json:"violating_licenses"`
	NonCompliantPackageCount uint64   `json:"non_compliant_package_count"`
	DirectCount              uint64   `json:"direct_count"`
	TransitiveCount          uint64   `json:"transitive_count"`
}

// AffectedProject represents a project affected by a specific CVE.
type AffectedProject struct {
	SBOMID       string `json:"sbom_id"`
	SourceFile   string `json:"source_file"`
	DocumentName string `json:"document_name"`
	// Cluster and Namespace keep the same project in two clusters apart (#459).
	Cluster      string `json:"cluster"`
	Namespace    string `json:"namespace"`
	WorkloadKind string `json:"workload_kind,omitempty"`
	WorkloadName string `json:"workload_name,omitempty"`
	WorkloadUID  string `json:"workload_uid,omitempty"`
	PURL         string `json:"purl"`
	PackageName  string `json:"package_name"`
	Version      string `json:"version"`
	Severity     string `json:"severity"`
	VEXStatus    string `json:"vex_status,omitempty"`
	// IsDirect is DependencyScope == "direct"; kept for existing clients.
	IsDirect        bool    `json:"is_direct"`
	DependencyScope string  `json:"dependency_scope"`
	DependencyDepth *uint16 `json:"dependency_depth,omitempty"`
	// ScopeReason explains why dependency_scope is "unknown" (e.g. "no-dependency-graph", #537).
	ScopeReason string `json:"scope_reason,omitempty"`
}

// DependencyStatsItem is a cross-project dependency usage statistic.
type DependencyStatsItem struct {
	PackageName  string   `json:"package_name"`
	PURL         string   `json:"purl"`
	ProjectCount uint64   `json:"project_count"`
	Versions     []string `json:"versions"`
	VulnCount    uint64   `json:"vuln_count"`
}

// DependencyStatsResponse wraps the dependency statistics response.
type DependencyStatsResponse struct {
	TotalUniqueDeps uint64                `json:"total_unique_deps"`
	TopDependencies []DependencyStatsItem `json:"top_dependencies"`
}

// VersionSkewItem represents a package with inconsistent versions across projects.
type VersionSkewItem struct {
	PackageName     string              `json:"package_name"`
	PURL            string              `json:"purl"`
	VersionCount    uint64              `json:"version_count"`
	ProjectCount    uint64              `json:"project_count"`
	IsDirectInCount uint64              `json:"is_direct_in_count"`
	Versions        []VersionSkewDetail `json:"versions"`
}

// VersionSkewDetail shows per-version breakdown for a skewed package.
type VersionSkewDetail struct {
	Version      string   `json:"version"`
	ProjectCount uint64   `json:"project_count"`
	Projects     []string `json:"projects"`
}

// VersionSkewResponse wraps the version skew statistics response.
type VersionSkewResponse struct {
	TotalSkewedPackages uint64            `json:"total_skewed_packages"`
	Items               []VersionSkewItem `json:"items"`
	Page                uint64            `json:"page"`
	PageSize            uint64            `json:"page_size"`
}

// DependencySearchProject represents a project using a specific package.
type DependencySearchProject struct {
	ProjectName string `json:"project_name"`
	Version     string `json:"version"`
	SBOMID      string `json:"sbom_id"`
}

// DependencySearchResult represents a package found by search.
type DependencySearchResult struct {
	PackageName  string                    `json:"package_name"`
	PURL         string                    `json:"purl"`
	ProjectCount uint64                    `json:"project_count"`
	Versions     []string                  `json:"versions"`
	Projects     []DependencySearchProject `json:"projects"`
}

// DependencySearchResponse wraps the package search response.
type DependencySearchResponse struct {
	TotalResults uint64                   `json:"total_results"`
	Items        []DependencySearchResult `json:"items"`
	Page         uint64                   `json:"page"`
	PageSize     uint64                   `json:"page_size"`
	Query        string                   `json:"query"`
}

// PackageDetailResponse returns all projects using a specific package (paginated).
type PackageDetailResponse struct {
	PackageName   string                    `json:"package_name"`
	TotalProjects uint64                    `json:"total_projects"`
	Projects      []DependencySearchProject `json:"projects"`
	Page          uint64                    `json:"page"`
	PageSize      uint64                    `json:"page_size"`
}

// GlobalSearchPackage is a package hit in the global search response.
type GlobalSearchPackage struct {
	PackageName  string `json:"package_name"`
	PURL         string `json:"purl"`
	ProjectCount uint64 `json:"project_count"`
}

// GlobalSearchProject is a project hit in the global search response.
type GlobalSearchProject struct {
	ProjectName  string `json:"project_name"`
	SBOMCount    uint64 `json:"sbom_count"`
	LatestSBOMID string `json:"latest_sbom_id"`
}

// GlobalSearchVulnerability is a vulnerability hit in the global search response.
type GlobalSearchVulnerability struct {
	VulnID string `json:"vuln_id"`
	// CVEID and Aliases as on VulnerabilityListItem (#412); the search also
	// matches on any alias.
	CVEID         string   `json:"cve_id,omitempty"`
	Aliases       []string `json:"aliases,omitempty"`
	CWEIDs        []string `json:"cwe_ids,omitempty"`
	Severity      string   `json:"severity"`
	Summary       string   `json:"summary"`
	AffectedSBOMs uint64   `json:"affected_sboms"`
}

// GlobalSearchLicense is a license hit in the global search response.
type GlobalSearchLicense struct {
	LicenseID string `json:"license_id"`
	Category  string `json:"category"`
	SBOMCount uint64 `json:"sbom_count"`
}

// GlobalSearchResponse is the faceted response for /api/v1/search.
// Each facet returns up to `limit` items plus the total match count.
type GlobalSearchResponse struct {
	Query                string                      `json:"query"`
	Packages             []GlobalSearchPackage       `json:"packages"`
	TotalPackages        uint64                      `json:"total_packages"`
	Projects             []GlobalSearchProject       `json:"projects"`
	TotalProjects        uint64                      `json:"total_projects"`
	Vulnerabilities      []GlobalSearchVulnerability `json:"vulnerabilities"`
	TotalVulnerabilities uint64                      `json:"total_vulnerabilities"`
	Licenses             []GlobalSearchLicense       `json:"licenses"`
	TotalLicenses        uint64                      `json:"total_licenses"`
}

// ClusterListItem represents a cluster in the cluster listing.
type ClusterListItem struct {
	Name         string `json:"name"`
	SBOMCount    uint64 `json:"sbom_count"`
	PackageCount uint64 `json:"package_count"`
	VulnCount    uint64 `json:"vuln_count"`
	LastIngested string `json:"last_ingested,omitempty"`
}

// ClusterStats is the response DTO for per-cluster statistics.
type ClusterStats struct {
	Cluster              string            `json:"cluster"`
	TotalSBOMs           uint64            `json:"total_sboms"`
	TotalPackages        uint64            `json:"total_packages"`
	TotalVulnerabilities uint64            `json:"total_vulnerabilities"`
	CriticalVulns        uint64            `json:"critical_vulns"`
	HighVulns            uint64            `json:"high_vulns"`
	MediumVulns          uint64            `json:"medium_vulns"`
	LowVulns             uint64            `json:"low_vulns"`
	LicenseBreakdown     map[string]uint64 `json:"license_breakdown"`
	LastIngested         string            `json:"last_ingested,omitempty"`
}

// NamespaceListItem represents a namespace in the namespace listing (#138).
// A namespace name is only unique within a cluster, so ClusterCount tells the
// caller whether `payments` here means one team or the same name reused in
// several clusters. Cluster is set only when the listing was filtered.
type NamespaceListItem struct {
	Name         string `json:"name"`
	Cluster      string `json:"cluster,omitempty"`
	ClusterCount uint64 `json:"cluster_count"`
	SBOMCount    uint64 `json:"sbom_count"`
	PackageCount uint64 `json:"package_count"`
	VulnCount    uint64 `json:"vuln_count"`
	LastIngested string `json:"last_ingested,omitempty"`
}

// NamespaceStats is the response DTO for per-namespace statistics. It mirrors
// ClusterStats so both drill-downs render with the same UI components.
type NamespaceStats struct {
	Namespace            string            `json:"namespace"`
	Cluster              string            `json:"cluster,omitempty"`
	Clusters             []string          `json:"clusters"`
	TotalSBOMs           uint64            `json:"total_sboms"`
	TotalPackages        uint64            `json:"total_packages"`
	TotalVulnerabilities uint64            `json:"total_vulnerabilities"`
	CriticalVulns        uint64            `json:"critical_vulns"`
	HighVulns            uint64            `json:"high_vulns"`
	MediumVulns          uint64            `json:"medium_vulns"`
	LowVulns             uint64            `json:"low_vulns"`
	LicenseBreakdown     map[string]uint64 `json:"license_breakdown"`
	LastIngested         string            `json:"last_ingested,omitempty"`
}

// FleetProject is a leaf of the ownership tree.
type FleetProject struct {
	Name         string `json:"name"`
	SBOMCount    uint64 `json:"sbom_count"`
	VulnCount    uint64 `json:"vuln_count"`
	LastIngested string `json:"last_ingested,omitempty"`
}

// FleetNamespace groups projects inside one cluster.
type FleetNamespace struct {
	Name      string         `json:"name"`
	SBOMCount uint64         `json:"sbom_count"`
	VulnCount uint64         `json:"vuln_count"`
	Projects  []FleetProject `json:"projects"`
}

// FleetCluster is the root of the ownership tree returned by
// GET /api/v1/fleet. Unassigned dimensions appear as an empty name.
type FleetCluster struct {
	Name       string           `json:"name"`
	SBOMCount  uint64           `json:"sbom_count"`
	VulnCount  uint64           `json:"vuln_count"`
	Namespaces []FleetNamespace `json:"namespaces"`
}

// ProjectListItem is the response DTO for the project list view.
//
// Count semantics (#398, frozen at 1.0): PackageCount and VulnCount are
// de-duplicated across every SBOM of the project. A component shipped in all
// ten versions of a project counts once, not ten times; a (vuln_id, purl) pair
// present in five versions counts once. Before #398 both were per-SBOM sums,
// which made a project's numbers grow with the number of versions uploaded
// rather than with what it actually contains.
type ProjectListItem struct {
	ProjectName    string `json:"project_name"`
	SBOMCount      uint64 `json:"sbom_count"`
	PackageCount   uint64 `json:"package_count"`
	VulnCount      uint64 `json:"vuln_count"`
	LatestIngested string `json:"latest_ingested"`
	LatestSBOMID   string `json:"latest_sbom_id"`
	// Tags (#357) are the union of the grouping labels across this project's
	// SBOMs. A project keeps its identity here — the tag is a label on it, not
	// a replacement for it — so a project with three SBOMs stays one row and
	// merely carries the groupings those SBOMs were ingested with.
	Tags []string `json:"tags"`
	// Parent is the product this project belongs to, resolved at query time
	// (internal/projectgroup); ParentSource says how: config (mapping file),
	// explicit (bucket, path layout, ?parent=), tag, repo, document, purl or
	// supplier. Both omitted when the project has no parent.
	Parent       string `json:"parent,omitempty"`
	ParentSource string `json:"parent_source,omitempty"`
}

// ProjectGroupItem is one row of GET /api/v1/projects?group_by=parent: a
// parent with its member projects, or a project that belongs to no parent
// (a group of one).
//
// Counts follow ProjectListItem: PackageCount and VulnCount are de-duplicated
// across every SBOM of every member, so they are not the sum of the members'
// counts. SBOMCount is the plain sum.
type ProjectGroupItem struct {
	// Name is the parent's name, or the project's own name for a group of one.
	Name string `json:"name"`
	// IsProject reports whether Name is itself a project (the parent has its
	// own SBOMs, like argo) rather than only a label (an owner, a product
	// name from the mapping file).
	IsProject      bool     `json:"is_project"`
	ProjectCount   uint64   `json:"project_count"`
	SBOMCount      uint64   `json:"sbom_count"`
	PackageCount   uint64   `json:"package_count"`
	VulnCount      uint64   `json:"vuln_count"`
	LatestIngested string   `json:"latest_ingested"`
	Tags           []string `json:"tags"`
	// Sources are the distinct ParentSource values of the members, so the UI
	// can say why they were grouped. Empty for a group of one.
	Sources []string `json:"sources"`
	// Owner is the owner the automatic grouping used (e.g. "argoproj"), when
	// one did.
	Owner string `json:"owner,omitempty"`
	// Members are the projects in the group: the parent project first when it
	// is one, then the others by name.
	Members []ProjectListItem `json:"members"`
}

// ProjectDetail is the response DTO for GET /api/v1/projects/{name} (#398):
// one project as a unit, aggregated across all of its SBOMs. It mirrors
// ClusterStats/NamespaceStats so the three drill-downs share UI components.
//
// Every count is de-duplicated across the project's SBOMs (see
// ProjectListItem). Severity buckets count distinct (vuln_id, purl) pairs, so
// a CRITICAL present in every version is one CRITICAL.
type ProjectDetail struct {
	ProjectName string   `json:"project_name"`
	Tags        []string `json:"tags"`
	// Parents are the entries of Tags that are themselves project names in
	// this instance. That is how a hierarchy is expressed without a second
	// identity column: a bucket laid out {parent}/{subproject}/… with layout
	// "tag/project" gives every sub-project its parent as a tag, and the UI
	// renders those tags as links up to the parent's page.
	Parents []string `json:"parents"`
	// RelatedProjectCount is the number of *other* projects carrying this
	// project's name as a tag — its sub-projects. The list itself is
	// GET /api/v1/projects?tag={name}, which already exists and paginates.
	RelatedProjectCount uint64 `json:"related_project_count"`

	SBOMCount     uint64 `json:"sbom_count"`
	PackageCount  uint64 `json:"package_count"`
	VulnCount     uint64 `json:"vuln_count"`
	CriticalVulns uint64 `json:"critical_vulns"`
	HighVulns     uint64 `json:"high_vulns"`
	MediumVulns   uint64 `json:"medium_vulns"`
	LowVulns      uint64 `json:"low_vulns"`
	// Remediation SLA counters derived at query time from remediation-policy.json (#411).
	OverdueCount     uint64 `json:"overdue_count"`
	DueWithin7DCount uint64 `json:"due_within_7d_count"`
	// KEVCount is the number of distinct (vuln_id, purl) findings in this
	// project listed in the KEV catalogue (#410).
	KEVCount uint64 `json:"kev_count"`
	// ScopeBreakdown splits the same findings by dependency scope.
	ScopeBreakdown map[string]SeverityCounts `json:"scope_breakdown,omitempty"`

	// LatestVersion is the highest document_version among the project's
	// SBOMs (ingest time breaks ties and orders unparseable versions),
	// LatestSBOMID its id — the natural entry point into the versions.
	LatestIngested string `json:"latest_ingested,omitempty"`
	LatestVersion  string `json:"latest_version,omitempty"`
	LatestSBOMID   string `json:"latest_sbom_id,omitempty"`
	// SourceRepo is the repository the project's SBOMs point at, when they
	// agree. Taken from the newest SBOM that has one.
	SourceRepo string `json:"source_repo,omitempty"`

	// Clusters and Namespaces are where this project is deployed — empty on
	// a catalogue instance, populated on a fleet.
	Clusters         []string          `json:"clusters"`
	Namespaces       []string          `json:"namespaces"`
	LicenseBreakdown map[string]uint64 `json:"license_breakdown"`
	// Parent / ParentSource / ParentOwner: the resolved parent (product) of
	// this project, see ProjectListItem. Omitted when it has none.
	Parent       string `json:"parent,omitempty"`
	ParentSource string `json:"parent_source,omitempty"`
	ParentOwner  string `json:"parent_owner,omitempty"`
	// Children are the projects whose resolved parent is this project.
	Children []string `json:"children"`
}

// ProjectPackageItem is one distinct component across a project's SBOMs
// (GET /api/v1/projects/{name}/packages, #398). The identity is the PURL, or
// name@version for packages without one.
type ProjectPackageItem struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	PURL    string `json:"purl,omitempty"`
	// SBOMCount is how many of the project's SBOMs ship this component —
	// "in 10 of 11 versions" is the answer a maintainer wants.
	SBOMCount uint64 `json:"sbom_count"`
	// VulnCount is the number of distinct vulnerability ids on this component
	// anywhere in the project.
	VulnCount uint64 `json:"vuln_count"`
}

// TagListItem describes one grouping label and its reach, powering a
// data-driven grouping UI: the frontend renders whatever tags an instance
// actually uses rather than a hard-coded list.
type TagListItem struct {
	Tag string `json:"tag"`
	// SBOMCount counts documents; ProjectCount counts the distinct projects
	// behind them. The latter is what a grouping is really about — 300 SBOMs
	// across 40 sandbox applications should read as "40 projects", not "300".
	SBOMCount    uint64 `json:"sbom_count"`
	ProjectCount uint64 `json:"project_count"`
	// IsProject (#398) is true when the tag is also the name of a project in
	// this instance — i.e. it is a parent, and the projects carrying it are
	// its sub-projects. The UI renders such tags as a link to the parent's
	// page rather than as a plain filter chip.
	IsProject bool `json:"is_project"`
}

// OriginItem represents a distinct origin and how many SBOMs were produced
// under it (#455).
type OriginItem struct {
	Origin    string `json:"origin"`
	SBOMCount uint64 `json:"sbom_count"`
}

// OSVStatus is the response DTO for GET /api/v1/osv/status (#547): where
// vulnerability data comes from and, with OSV_MODE=local, how current and
// complete the snapshot is. Coverage is counted, never listed: the response
// names no package.
type OSVStatus struct {
	// Mode is "remote" (api.osv.dev) or "local" (OSV export snapshots).
	Mode string `json:"mode"`
	// State summarises the local snapshot, most severe first: "missing" (no
	// snapshot), "sync_failed" (the last sync failed, an older snapshot is in
	// use), "stale" (older than max_age_seconds), "incomplete" (the last
	// refresh could not evaluate every package) or "ok". Empty when remote.
	State         string           `json:"state,omitempty"`
	Snapshot      *OSVSnapshotInfo `json:"snapshot,omitempty"`
	Sync          *OSVSyncInfo     `json:"sync,omitempty"`
	AgeSeconds    *int64           `json:"age_seconds,omitempty"`
	MaxAgeSeconds int64            `json:"max_age_seconds,omitempty"`
	Stale         bool             `json:"stale"`
	Coverage      *OSVCoverageInfo `json:"coverage,omitempty"`
}

// OSVSnapshotInfo identifies the active snapshot.
type OSVSnapshotInfo struct {
	ID         string    `json:"id"`
	CreatedAt  time.Time `json:"created_at"`
	Global     bool      `json:"global"`
	Ecosystems []string  `json:"ecosystems"`
	Records    int       `json:"records"`
}

// OSVSyncInfo is the outcome of the last snapshot sync.
type OSVSyncInfo struct {
	LastAttemptAt time.Time  `json:"last_attempt_at"`
	LastResult    string     `json:"last_result"` // updated | unchanged | failed
	LastError     string     `json:"last_error,omitempty"`
	LastSuccessAt *time.Time `json:"last_success_at,omitempty"`
	LastUpdatedAt *time.Time `json:"last_updated_at,omitempty"`
}

// OSVCoverageInfo is the coverage of the last refresher run.
type OSVCoverageInfo struct {
	At                time.Time      `json:"at"`
	SnapshotID        string         `json:"snapshot_id"`
	Checked           int            `json:"checked"`
	Incomplete        int            `json:"incomplete"`
	Reasons           map[string]int `json:"reasons"`
	MissingEcosystems []string       `json:"missing_ecosystems"`
}
