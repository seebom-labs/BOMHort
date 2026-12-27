package models

import (
	"time"

	"github.com/google/uuid"
)

// SBOM represents the metadata of a single SPDX document.
type SBOM struct {
	IngestedAt        time.Time `json:"ingested_at"`
	SBOMID            uuid.UUID `json:"sbom_id"`
	SourceFile        string    `json:"source_file"`
	SPDXVersion       string    `json:"spdx_version"`
	DocumentName      string    `json:"document_name"`
	DocumentNamespace string    `json:"document_namespace"`
	SHA256Hash        string    `json:"sha256_hash"`
	CreationDate      time.Time `json:"creation_date"`
	CreatorTools      []string  `json:"creator_tools"`
	Cluster           string    `json:"cluster,omitempty"`
	// Namespace (#138) and Project (#57) are the two ownership dimensions
	// orthogonal to Cluster. Note that Namespace is the *deployment* namespace
	// (Kubernetes tenant boundary) and has nothing to do with
	// DocumentNamespace above, which is the SPDX document's URI identifier.
	Namespace string `json:"namespace,omitempty"`
	Project   string `json:"project,omitempty"`
	// Origin (#455) records how the SBOM was produced: cluster-scan, ci,
	// registry, vendor, manual. '' = unassigned/legacy.
	Origin string `json:"origin,omitempty"`
	// Workload identity (#458) identifies the running Kubernetes workload
	// when the SBOM was produced by a runtime pod scanner.
	WorkloadKind string `json:"workload_kind,omitempty"`
	WorkloadName string `json:"workload_name,omitempty"`
	WorkloadUID  string `json:"workload_uid,omitempty"`
	// ProducerIdentifiers preserves document-extracted identifiers, including
	// values that conflict with explicit ownership and therefore do not win.
	ProducerIdentifiers map[string]string `json:"producer_identifiers,omitempty"`
	// SourceRepo/SourceRef (#332) name where the product's source lives:
	// a normalised https repository URL and the commit/tag/branch the SBOM
	// was generated from. Extracted from the document at parse time
	// (internal/sourcerepo), overridable via X-Source-Repo/X-Source-Ref
	// upload headers and PATCH /api/v1/sboms/{id}. '' = unknown.
	SourceRepo string `json:"source_repo,omitempty"`
	SourceRef  string `json:"source_ref,omitempty"`
	// DocumentVersion is the version of the product the document DESCRIBES
	// (SPDX root package versionInfo, CycloneDX metadata.component.version),
	// extracted at parse time. '' = the document does not state one.
	DocumentVersion string `json:"document_version,omitempty"`
	// Tags (#357) group projects along a deployment-neutral axis:
	// "sandbox-applications", "graduated", "team-platform". Unlike the
	// ownership triple above they say nothing about where the workload runs,
	// which is what makes them usable on catalogue-style instances that have
	// no cluster at all. Tags group projects, they do not replace them — a
	// tagged SBOM keeps its own Project.
	Tags []string `json:"tags,omitempty"`
	// Parent is an explicit parent (product) assignment from the ingest path:
	// bucket config, the "parent" path-layout token, ?parent= on upload or the
	// PARENT default. '' = none; the parent is then resolved at query time
	// from the mapping file and automatic signals (internal/projectgroup).
	Parent string `json:"parent,omitempty"`
	// RootPURL and Supplier are grouping signals extracted at parse time:
	// the package URL of the described component and who ships it. Used only
	// to resolve a parent for products without a repository URL.
	RootPURL    string `json:"root_purl,omitempty"`
	Supplier    string `json:"supplier,omitempty"`
	ImageRef    string `json:"image_ref,omitempty"`
	ImageDigest string `json:"image_digest,omitempty"`
	// QualityScore (0-100) measures document completeness and compliance with
	// NTIA / BSI TR-03183 minimum elements (#537).
	QualityScore uint8 `json:"quality_score"`
	// QualityFlags lists reasons for score deductions (e.g. no-dependency-graph,
	// low-purl-coverage, missing-supplier).
	QualityFlags []string `json:"quality_flags,omitempty"`
	// UploadedBy (#456) records which named API key uploaded the document.
	// '' = unassigned/legacy or uploaded via service token / flat key.
	UploadedBy string `json:"uploaded_by,omitempty"`
}

// SBOMPackages stores the full dependency tree of an SBOM as parallel arrays.
// One row per SBOM – ClickHouse compresses columnar arrays extremely well.
type SBOMPackages struct {
	IngestedAt      time.Time `json:"ingested_at"`
	SBOMID          uuid.UUID `json:"sbom_id"`
	SourceFile      string    `json:"source_file"`
	PackageSPDXIDs  []string  `json:"package_spdx_ids"`
	PackageNames    []string  `json:"package_names"`
	PackageVersions []string  `json:"package_versions"`
	PackagePURLs    []string  `json:"package_purls"`
	PackageLicenses []string  `json:"package_licenses"`
	// PackageLicenseSources is parallel to PackageLicenses: where each license
	// came from, or why there is none (vocabulary in internal/license/source.go).
	PackageLicenseSources []string `json:"package_license_sources"`
	RelSourceIndices      []uint32 `json:"rel_source_indices"`
	RelTargetIndices      []uint32 `json:"rel_target_indices"`
	RelTypes              []string `json:"rel_types"`
	// PackageDepths is parallel to PackageNames: each package's distance from
	// the described product along the relationship graph (0 root, 1 direct,
	// ≥2 transitive, depgraph.Unknown when not derivable). Computed once at
	// parse time by internal/sbom; the UI and the findings tables read it to
	// tell direct from transitive dependencies.
	PackageDepths []uint16 `json:"package_depths"`
	// LicenseDiscrepancy is parallel to PackageNames: scan-derived discovered license
	// expressions from ClearlyDefined that disagree with the declared license.
	// Empty string when there is no discrepancy (#530).
	LicenseDiscrepancy []string `json:"license_discrepancy,omitempty"`
	// LookalikeOf is parallel to PackageNames: legitimate packages this
	// package may be a look-alike or typosquat of, resolved via deps.dev.
	LookalikeOf []string `json:"lookalike_of,omitempty"`
	Cluster     string   `json:"cluster,omitempty"`
	Namespace   string   `json:"namespace,omitempty"`
	Project     string   `json:"project,omitempty"`
	ImageDigest string   `json:"image_digest,omitempty"`
	// RootIndices marks the package(s) the SBOM DESCRIBES – the product itself,
	// not a dependency. Kept in the arrays (index 0 is the dependency-tree root)
	// but excluded from license compliance. Not persisted to ClickHouse.
	RootIndices []uint32 `json:"-"`
	// DirectIndices are packages known to be direct dependencies although no
	// root package is present in the arrays: CycloneDX keeps the product in
	// metadata.component, so its dependsOn targets are recorded here as
	// depth-1 seeds for the depth walk. Not persisted to ClickHouse.
	DirectIndices []uint32 `json:"-"`
}

const (
	// FindingKindVulnerability marks standard security vulnerabilities.
	FindingKindVulnerability = "vulnerability"
	// FindingKindMalicious marks intentionally compromised or malicious packages (OpenSSF MAL-*).
	FindingKindMalicious = "malicious"
)

// Vulnerability represents a single vulnerability discovered via the OSV API.
type Vulnerability struct {
	DiscoveredAt     time.Time `json:"discovered_at"`
	SBOMID           uuid.UUID `json:"sbom_id"`
	SourceFile       string    `json:"source_file"`
	PURL             string    `json:"purl"`
	VulnID           string    `json:"vuln_id"`
	Severity         string    `json:"severity"`
	CVSSScore        float32   `json:"cvss_score,omitempty"`
	CVSSVector       string    `json:"cvss_vector,omitempty"`
	CVSSVersion      string    `json:"cvss_version,omitempty"`
	Summary          string    `json:"summary"`
	AffectedVersions []string  `json:"affected_versions"`
	// Aliases are the other identifiers OSV lists for the same flaw
	// (GHSA-… ↔ CVE-… ↔ GO-…). VEX matching accepts any of them: a
	// statement written about the CVE must hit the finding stored under
	// its GHSA id.
	Aliases []string `json:"aliases,omitempty"`
	// CWEIDs are the weakness classes of the flaw (#409), extracted from
	// OSV database_specific.cwe_ids. Empty for NVD-sourced entries that
	// carry none; backfilled from osv_json (migration 034).
	CWEIDs       []string `json:"cwe_ids,omitempty"`
	FixedVersion string   `json:"fixed_version"`
	OSVJSON      string   `json:"osv_json"`
	// DependencyDepth is the smallest depth of the affected PURL in the SBOM
	// (see SBOMPackages.PackageDepths); depgraph.Unknown when not derivable.
	DependencyDepth uint16 `json:"dependency_depth"`
	// FindingKind distinguishes normal software vulnerabilities ("vulnerability")
	// from intentionally compromised or malicious packages ("malicious", e.g. MAL-*).
	FindingKind string `json:"finding_kind,omitempty"`
	// AdvisorySource is "osv" for a finding osv.dev reported, else the name
	// of the ADVISORY_SOURCES feed that decided it.
	AdvisorySource string `json:"advisory_source,omitempty"`
	// AdvisoryStatus is the feed's status for the finding (affected,
	// under_investigation, pending_upstream_fix, fix_not_planned,
	// not_affected); "" for an osv.dev finding.
	AdvisoryStatus string `json:"advisory_status,omitempty"`
	// ComponentLocation is a JSON array of {purl, location, architecture}:
	// where in the image the feed says the vulnerable file sits.
	ComponentLocation string `json:"component_location,omitempty"`

	Cluster     string `json:"cluster,omitempty"`
	Namespace   string `json:"namespace,omitempty"`
	Project     string `json:"project,omitempty"`
	ImageDigest string `json:"image_digest,omitempty"`

	// Reachability evidence (#535): reachable, not_reachable, or unknown.
	Reachability   string    `json:"reachability,omitempty"`
	EvidenceSource string    `json:"evidence_source,omitempty"`
	EvidenceRef    string    `json:"evidence_ref,omitempty"`
	EvidenceAt     time.Time `json:"evidence_at,omitempty"`
}

// Reachability vocabulary constants (#535).
const (
	ReachabilityReachable    = "reachable"
	ReachabilityNotReachable = "not_reachable"
	ReachabilityUnknown      = "unknown"
)

// LicenseCompliance represents the compliance status for a license within an SBOM.
type LicenseCompliance struct {
	CheckedAt            time.Time `json:"checked_at"`
	SBOMID               uuid.UUID `json:"sbom_id"`
	SourceFile           string    `json:"source_file"`
	LicenseID            string    `json:"license_id"`
	Category             string    `json:"category"` // permissive, copyleft, unapproved, unknown
	PackageCount         uint32    `json:"package_count"`
	NonCompliantPackages []string  `json:"non_compliant_packages"`
	ExemptedPackages     []string  `json:"exempted_packages"`
	ExemptionReason      string    `json:"exemption_reason"`
	Cluster              string    `json:"cluster,omitempty"`
	Namespace            string    `json:"namespace,omitempty"`
	Project              string    `json:"project,omitempty"`
	Origin               string    `json:"origin,omitempty"`
}

// IngestionJob represents a job in the ClickHouse-based queue.
type IngestionJob struct {
	CreatedAt    time.Time  `json:"created_at"`
	JobID        uuid.UUID  `json:"job_id"`
	SourceFile   string     `json:"source_file"`
	SHA256Hash   string     `json:"sha256_hash"`
	Status       string     `json:"status"`   // pending, processing, done, failed
	JobType      string     `json:"job_type"` // sbom, vex, license_recheck
	ClaimedBy    string     `json:"claimed_by"`
	ClaimedAt    *time.Time `json:"claimed_at,omitempty"`
	FinishedAt   *time.Time `json:"finished_at,omitempty"`
	ErrorMessage string     `json:"error_message,omitempty"`
	Cluster      string     `json:"cluster,omitempty"`
	Namespace    string     `json:"namespace,omitempty"`
	Project      string     `json:"project,omitempty"`
	// Workload identity (#458) passed from upload parameters to worker.
	WorkloadKind string `json:"workload_kind,omitempty"`
	WorkloadName string `json:"workload_name,omitempty"`
	WorkloadUID  string `json:"workload_uid,omitempty"`
	// SourceRepo/SourceRef (#332) carry an explicit X-Source-Repo /
	// X-Source-Ref upload override from the gateway to the parsing worker.
	// Empty for watcher-enqueued jobs — the worker then keeps whatever the
	// document itself yields.
	SourceRepo string `json:"source_repo,omitempty"`
	SourceRef  string `json:"source_ref,omitempty"`
	// TargetSBOMID (#350) carries an explicit ?sbom_id= VEX-upload mapping
	// from the gateway to the parsing worker. Empty for SBOM jobs and for
	// watcher-enqueued VEX jobs (the worker then auto-resolves per product).
	TargetSBOMID string `json:"target_sbom_id,omitempty"`
	// Tags (#357) carry the grouping labels from the watcher's bucket config
	// or the gateway's ?tags= parameter through to the parsing worker.
	Tags []string `json:"tags,omitempty"`
	// Parent carries an explicit parent assignment (bucket config, path
	// layout, ?parent=) from the watcher or gateway to the parsing worker.
	Parent      string `json:"parent,omitempty"`
	Origin      string `json:"origin,omitempty"`
	ImageRef    string `json:"image_ref,omitempty"`
	ImageDigest string `json:"image_digest,omitempty"`
	// RetryAfter keeps a newly enqueued job unclaimable until then. Zero
	// means immediately.
	RetryAfter time.Time `json:"retry_after,omitempty"`
	// UploadedBy (#456) carries credential attribution from uploadHandler to the worker.
	UploadedBy string `json:"uploaded_by,omitempty"`
	// Version is the created_at of the job's latest queue row. Every new
	// status row is written strictly after it, so ReplacingMergeTree and
	// argMax never see a tie or an older transition as the latest state.
	Version time.Time `json:"-"`
}

// StoredDocument is a row in document_store (#256): the reference to the
// original SBOM bytes captured at ingest, plus integrity metadata. The bytes
// themselves live in the blob store addressed by StorageRef.
type StoredDocument struct {
	StoredAt        time.Time `json:"stored_at"`
	SBOMID          uuid.UUID `json:"sbom_id"`
	Cluster         string    `json:"cluster,omitempty"`
	Namespace       string    `json:"namespace,omitempty"`
	Project         string    `json:"project,omitempty"`
	Origin          string    `json:"origin,omitempty"`
	SourceFile      string    `json:"source_file"`
	StorageBackend  string    `json:"storage_backend"` // s3 | fs
	StorageRef      string    `json:"storage_ref"`     // s3://bucket/key or fs://relative/path
	SHA256Hash      string    `json:"sha256_hash"`     // of the original (decoded) bytes
	SizeBytes       uint64    `json:"size_bytes"`      // of the original (decoded) bytes
	ContentType     string    `json:"content_type"`
	ContentEncoding string    `json:"content_encoding"`  // "" (identity) | gzip — how the blob is stored
	StoredSizeBytes uint64    `json:"stored_size_bytes"` // bytes actually occupied in the blob store
}

// Job status constants.
const (
	JobStatusPending    = "pending"
	JobStatusProcessing = "processing"
	JobStatusDone       = "done"
	JobStatusFailed     = "failed"
)

// Job type constants.
const (
	JobTypeSBOM = "sbom"
	JobTypeVEX  = "vex"
	// JobTypeLicenseRecheck re-applies the current license exceptions to the
	// stored license_compliance rows. SHA256Hash holds the digest of the
	// exceptions document it was enqueued for.
	JobTypeLicenseRecheck = "license_recheck"
)

// VEXProductWide is the sentinel stored in vex_statements.product_purl for a
// statement that applies to the product as a whole rather than to one of its
// components.
//
// OpenVEX allows a statement to name only products[] with no subcomponents[],
// which asserts the status for the entire product — "this application is not
// affected by CVE-X", regardless of which library carries the vulnerable code.
// Such a statement has no component purl to match against
// vulnerabilities.purl, so suppression joins test for this sentinel in
// addition to an exact purl match. '*' can never collide with a real purl,
// which always starts with "pkg:".
const VEXProductWide = "*"

// VEXStatement represents a single VEX statement linking a product to a vulnerability status.
type VEXStatement struct {
	IngestedAt time.Time `json:"ingested_at"`
	VEXID      uuid.UUID `json:"vex_id"`
	DocumentID string    `json:"document_id"`
	SourceFile string    `json:"source_file"`
	// SBOMID scopes the statement to one SBOM (#350). Empty = global/legacy:
	// the statement matches every SBOM, but a scoped statement always beats
	// a global one. Stored as String in ClickHouse so '' can mean "global".
	SBOMID string `json:"sbom_id,omitempty"`
	// ProductRef is the OpenVEX product @id (or purl identifier) this
	// statement was made about. Persisted (migration 020) so statements
	// whose product SBOM had not been ingested yet can be re-resolved
	// later — without the ref an unscoped statement was inert forever.
	ProductRef string `json:"product_ref,omitempty"`
	// ProductWide reports that the document named a product with no
	// subcomponents, i.e. the status covers every component of the product.
	// Not persisted: once ProductRef resolves to an SBOM the parsing worker
	// rewrites ProductPURL to VEXProductWide, which is what the suppression
	// joins read.
	ProductWide     bool   `json:"-"`
	ProductPURL     string `json:"product_purl"`
	VulnID          string `json:"vuln_id"`
	Status          string `json:"status"`        // not_affected, affected, fixed, under_investigation
	Justification   string `json:"justification"` // component_not_present, vulnerable_code_not_present, etc.
	ImpactStatement string `json:"impact_statement"`
	ActionStatement string `json:"action_statement"`
	// ActionStatementTimestamp (#413, migration 033) is when the action
	// statement was issued (OpenVEX action_statement_timestamp). Zero for
	// rows ingested before the migration and for producers that omit it.
	ActionStatementTimestamp time.Time `json:"action_statement_timestamp,omitempty"`
	VEXTimestamp             time.Time `json:"vex_timestamp"`
	// Provenance (#334): who (or what) issued the statement. Author, Role
	// and Tooling come from the OpenVEX document; StatusNotes from the
	// statement (automated producers write confidence + reasoning there).
	Author      string `json:"author,omitempty"`
	Role        string `json:"role,omitempty"`
	Tooling     string `json:"tooling,omitempty"`
	StatusNotes string `json:"status_notes,omitempty"`
	Cluster     string `json:"cluster,omitempty"`
	Namespace   string `json:"namespace,omitempty"`
	Project     string `json:"project,omitempty"`
	Origin      string `json:"origin,omitempty"`
}

// VEX status constants (OpenVEX spec).
const (
	VEXStatusNotAffected        = "not_affected"
	VEXStatusAffected           = "affected"
	VEXStatusFixed              = "fixed"
	VEXStatusUnderInvestigation = "under_investigation"
)
