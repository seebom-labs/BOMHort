package clickhouse

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/seebom-labs/bomhort/backend/internal/advisory"
	"github.com/seebom-labs/bomhort/backend/internal/depgraph"
	"github.com/seebom-labs/bomhort/backend/pkg/models"
)

// InsertSBOM inserts a single SBOM metadata row.
func (c *Client) InsertSBOM(ctx context.Context, sbom *models.SBOM) error {
	batch, err := c.Conn.PrepareBatch(ctx,
		`INSERT INTO sboms (
			ingested_at, sbom_id, source_file, spdx_version,
			document_name, document_namespace, sha256_hash,
			creation_date, creator_tools, cluster, namespace, project,
			workload_kind, workload_name, workload_uid,
			producer_identifiers,
			source_repo, source_ref, document_version, tags,
			parent, root_purl, supplier, origin, image_ref, image_digest,
			quality_score, quality_flags, uploaded_by
		)`)
	if err != nil {
		return fmt.Errorf("failed to prepare sbom batch: %w", err)
	}

	qualityFlags := sbom.QualityFlags
	if qualityFlags == nil {
		qualityFlags = []string{}
	}
	producerIdentifiers := sbom.ProducerIdentifiers
	if producerIdentifiers == nil {
		producerIdentifiers = map[string]string{}
	}

	if err := batch.Append(
		sbom.IngestedAt,
		sbom.SBOMID,
		sbom.SourceFile,
		sbom.SPDXVersion,
		sbom.DocumentName,
		sbom.DocumentNamespace,
		sbom.SHA256Hash,
		sbom.CreationDate,
		sbom.CreatorTools,
		sbom.Cluster,
		sbom.Namespace,
		sbom.Project,
		sbom.WorkloadKind,
		sbom.WorkloadName,
		sbom.WorkloadUID,
		producerIdentifiers,
		sbom.SourceRepo,
		sbom.SourceRef,
		sbom.DocumentVersion,
		sbom.Tags,
		sbom.Parent,
		sbom.RootPURL,
		sbom.Supplier,
		sbom.Origin,
		sbom.ImageRef,
		sbom.ImageDigest,
		sbom.QualityScore,
		qualityFlags,
		sbom.UploadedBy,
	); err != nil {
		return fmt.Errorf("failed to append sbom: %w", err)
	}

	return batch.Send()
}

// InsertSBOMPackages inserts the parallel-array package row for an SBOM.
func (c *Client) InsertSBOMPackages(ctx context.Context, pkg *models.SBOMPackages) error {
	batch, err := c.Conn.PrepareBatch(ctx,
		`INSERT INTO sbom_packages (
			ingested_at, sbom_id, source_file,
			package_spdx_ids, package_names, package_versions,
			package_purls, package_licenses, package_license_sources,
			rel_source_indices, rel_target_indices, rel_types,
			package_depths,
			license_discrepancy,
			lookalike_of,
			cluster, namespace, project, image_digest
		)`)
	if err != nil {
		return fmt.Errorf("failed to prepare sbom_packages batch: %w", err)
	}

	if err := batch.Append(
		pkg.IngestedAt,
		pkg.SBOMID,
		pkg.SourceFile,
		pkg.PackageSPDXIDs,
		pkg.PackageNames,
		pkg.PackageVersions,
		pkg.PackagePURLs,
		pkg.PackageLicenses,
		licenseSourcesFor(pkg),
		pkg.RelSourceIndices,
		pkg.RelTargetIndices,
		pkg.RelTypes,
		depthsFor(pkg),
		licenseDiscrepanciesFor(pkg),
		lookalikesFor(pkg),
		pkg.Cluster,
		pkg.Namespace,
		pkg.Project,
		pkg.ImageDigest,
	); err != nil {
		return fmt.Errorf("failed to append sbom_packages: %w", err)
	}

	return batch.Send()
}

// licenseDiscrepanciesFor returns the license discrepancy expressions padded or
// trimmed to one entry per package, so the parallel arrays never disagree in length.
func licenseDiscrepanciesFor(pkg *models.SBOMPackages) []string {
	out := make([]string, len(pkg.PackageNames))
	copy(out, pkg.LicenseDiscrepancy)
	return out
}

// lookalikesFor returns the lookalike hints padded or trimmed to one entry
// per package, so the parallel arrays never disagree in length.
func lookalikesFor(pkg *models.SBOMPackages) []string {
	out := make([]string, len(pkg.PackageNames))
	copy(out, pkg.LookalikeOf)
	return out
}

// licenseSourcesFor returns the license sources padded or trimmed to one entry
// per package, so the parallel arrays never disagree in length.
func licenseSourcesFor(pkg *models.SBOMPackages) []string {
	out := make([]string, len(pkg.PackageLicenses))
	copy(out, pkg.PackageLicenseSources)
	return out
}

// depthsFor returns the package depths padded with depgraph.Unknown or
// trimmed to one entry per package, so the parallel arrays never disagree in
// length. An SBOM parsed without depths (nil) is "unknown" throughout.
func depthsFor(pkg *models.SBOMPackages) []uint16 {
	out := make([]uint16, len(pkg.PackageNames))
	n := copy(out, pkg.PackageDepths)
	for i := n; i < len(out); i++ {
		out[i] = depgraph.Unknown
	}
	return out
}

// InsertVulnerabilities batch-inserts vulnerability rows for an SBOM.
func (c *Client) InsertVulnerabilities(ctx context.Context, vulns []models.Vulnerability) error {
	if len(vulns) == 0 {
		return nil
	}

	batch, err := c.Conn.PrepareBatch(ctx,
		`INSERT INTO vulnerabilities (
			discovered_at, sbom_id, source_file, purl, vuln_id,
			severity, cvss_score, cvss_vector, cvss_version,
			summary, affected_versions, fixed_version, osv_json, aliases,
			cwe_ids,
			dependency_depth, finding_kind,
			advisory_source, advisory_status, component_location,
			cluster, namespace, project,
			image_digest,
			reachability, evidence_source, evidence_ref, evidence_at
		)`)
	if err != nil {
		return fmt.Errorf("failed to prepare vulnerabilities batch: %w", err)
	}

	for _, v := range vulns {
		kind := v.FindingKind
		if kind == "" {
			kind = models.FindingKindVulnerability
			if strings.HasPrefix(v.VulnID, "MAL-") {
				kind = models.FindingKindMalicious
			}
		}
		reachability := v.Reachability
		if reachability == "" {
			reachability = models.ReachabilityUnknown
		}
		evidenceAt := v.EvidenceAt
		if evidenceAt.IsZero() {
			evidenceAt = time.Unix(0, 0)
		}
		if err := batch.Append(
			v.DiscoveredAt,
			v.SBOMID,
			v.SourceFile,
			v.PURL,
			v.VulnID,
			v.Severity,
			v.CVSSScore,
			v.CVSSVector,
			v.CVSSVersion,
			v.Summary,
			v.AffectedVersions,
			v.FixedVersion,
			v.OSVJSON,
			v.Aliases,
			v.CWEIDs,
			v.DependencyDepth,
			kind,
			advisorySourceOrOSV(v.AdvisorySource),
			v.AdvisoryStatus,
			v.ComponentLocation,
			v.Cluster,
			v.Namespace,
			v.Project,
			v.ImageDigest,
			reachability,
			v.EvidenceSource,
			v.EvidenceRef,
			evidenceAt,
		); err != nil {
			return fmt.Errorf("failed to append vulnerability %s: %w", v.VulnID, err)
		}
	}

	return batch.Send()
}

// InsertLicenseCompliance batch-inserts license compliance rows for an SBOM.
func (c *Client) InsertLicenseCompliance(ctx context.Context, items []models.LicenseCompliance) error {
	if len(items) == 0 {
		return nil
	}

	batch, err := c.Conn.PrepareBatch(ctx,
		`INSERT INTO license_compliance (
			checked_at, sbom_id, source_file, license_id,
			category, package_count, non_compliant_packages,
			exempted_packages, exemption_reason,
			cluster, namespace, project
		)`)
	if err != nil {
		return fmt.Errorf("failed to prepare license_compliance batch: %w", err)
	}

	now := time.Now()
	for _, item := range items {
		exempted := item.ExemptedPackages
		if exempted == nil {
			exempted = []string{}
		}
		if err := batch.Append(
			now,
			item.SBOMID,
			item.SourceFile,
			item.LicenseID,
			item.Category,
			item.PackageCount,
			item.NonCompliantPackages,
			exempted,
			item.ExemptionReason,
			item.Cluster,
			item.Namespace,
			item.Project,
		); err != nil {
			return fmt.Errorf("failed to append license_compliance: %w", err)
		}
	}

	return batch.Send()
}

// InsertVEXStatements batch-inserts VEX statement rows.
func (c *Client) InsertVEXStatements(ctx context.Context, stmts []models.VEXStatement) error {
	if len(stmts) == 0 {
		return nil
	}

	batch, err := c.Conn.PrepareBatch(ctx,
		`INSERT INTO vex_statements (
			ingested_at, vex_id, document_id, source_file, sbom_id,
			product_ref, product_purl, vuln_id, status, justification,
			impact_statement, action_statement, action_statement_timestamp, vex_timestamp,
			author, role, tooling, status_notes,
			cluster, namespace, project
		)`)
	if err != nil {
		return fmt.Errorf("failed to prepare vex_statements batch: %w", err)
	}

	for _, s := range stmts {
		actionAt := s.ActionStatementTimestamp
		if actionAt.IsZero() {
			actionAt = time.Unix(0, 0)
		}
		if err := batch.Append(
			s.IngestedAt,
			s.VEXID,
			s.DocumentID,
			s.SourceFile,
			s.SBOMID,
			s.ProductRef,
			s.ProductPURL,
			s.VulnID,
			s.Status,
			s.Justification,
			s.ImpactStatement,
			s.ActionStatement,
			actionAt,
			s.VEXTimestamp,
			s.Author,
			s.Role,
			s.Tooling,
			s.StatusNotes,
			s.Cluster,
			s.Namespace,
			s.Project,
		); err != nil {
			return fmt.Errorf("failed to append vex_statement: %w", err)
		}
	}

	return batch.Send()
}

// advisorySourceOrOSV stores a row without a feed as osv.dev's, the column
// default, so a writer that never heard of feeds cannot write an empty
// source.
func advisorySourceOrOSV(s string) string {
	if s == "" {
		return "osv"
	}
	return s
}

// InsertAdvisoryRecords batch-inserts advisory feed records.
func (c *Client) InsertAdvisoryRecords(ctx context.Context, rows []advisory.Row) error {
	if len(rows) == 0 {
		return nil
	}
	batch, err := c.Conn.PrepareBatch(ctx,
		`INSERT INTO advisory_records (source, id, modified, package_keys, record_json)`)
	if err != nil {
		return fmt.Errorf("failed to prepare advisory_records batch: %w", err)
	}
	for _, r := range rows {
		keys := r.PackageKeys
		if keys == nil {
			keys = []string{}
		}
		if err := batch.Append(r.Source, r.ID, r.Modified, keys, r.RecordJSON); err != nil {
			return fmt.Errorf("failed to append advisory record %s/%s: %w", r.Source, r.ID, err)
		}
	}
	return batch.Send()
}
