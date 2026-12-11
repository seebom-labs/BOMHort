package clickhouse

import (
	"context"
	"fmt"
	"strings"

	"github.com/google/uuid"
	"github.com/seebom-labs/bomhort/backend/pkg/models"
)

type CryptoRepairVulnerability struct {
	PURL   string `json:"purl"`
	Delete bool   `json:"delete"`
	Depth  uint16 `json:"depth"`
}

type CryptoRepairRecord struct {
	RepairID   uuid.UUID                   `json:"repair_id"`
	DatabaseID uuid.UUID                   `json:"database_id"`
	SBOMID     uuid.UUID                   `json:"sbom_id"`
	Packages   models.SBOMPackages         `json:"packages"`
	Licenses   []models.LicenseCompliance  `json:"licenses"`
	Findings   []CryptoRepairVulnerability `json:"findings"`
	Quality    uint8                       `json:"quality"`
	Flags      []string                    `json:"flags"`
}

func (c *Client) CryptoRepairDatabaseID(ctx context.Context) (uuid.UUID, error) {
	var id uuid.UUID
	err := c.Conn.QueryRow(ctx, "SELECT uuid FROM system.databases WHERE name = currentDatabase()").Scan(&id)
	if err != nil {
		return uuid.Nil, fmt.Errorf("query database identity: %w", err)
	}
	if id == uuid.Nil {
		return uuid.Nil, fmt.Errorf("database has no persistent UUID; repair cannot safely resume")
	}
	return id, nil
}

func (c *Client) CryptoRepairDocument(ctx context.Context, id uuid.UUID) (*models.SBOM, error) {
	var s models.SBOM
	err := c.Conn.QueryRow(ctx, `SELECT ingested_at, sbom_id, source_file, spdx_version, document_name,
		sha256_hash, creation_date, creator_tools, document_version, root_purl, supplier
		FROM sboms FINAL WHERE sbom_id = ?`, id).Scan(&s.IngestedAt, &s.SBOMID, &s.SourceFile,
		&s.SPDXVersion, &s.DocumentName, &s.SHA256Hash, &s.CreationDate, &s.CreatorTools,
		&s.DocumentVersion, &s.RootPURL, &s.Supplier)
	if err != nil {
		return nil, fmt.Errorf("query repair document: %w", err)
	}
	return &s, nil
}

// ApplyCryptoRepair uses absolute, repeatable mutations so a durable journal
// can replay every step after a timeout or interrupted process.
func (c *Client) ApplyCryptoRepair(ctx context.Context, r CryptoRepairRecord) error {
	if err := validateCryptoRepairRecord(r); err != nil {
		return err
	}
	id, err := c.CryptoRepairDatabaseID(ctx)
	if err != nil {
		return err
	}
	if id != r.DatabaseID {
		return fmt.Errorf("repair journal belongs to another database")
	}
	p := r.Packages
	batch, err := c.Conn.PrepareBatch(ctx, `INSERT INTO crypto_repair_payload (
		repair_id, sbom_id, package_spdx_ids, package_names, package_versions, package_purls,
		package_licenses, package_license_sources, package_depths, license_discrepancy,
		rel_source_indices, rel_target_indices, rel_types, license_ids, license_counts,
		license_non_compliant, license_exempted, cluster, namespace, project)`)
	if err != nil {
		return fmt.Errorf("prepare repair payload: %w", err)
	}
	var licenseIDs []string
	var licenseCounts []uint32
	var nonCompliant, exempted [][]string
	for _, l := range r.Licenses {
		licenseIDs = append(licenseIDs, l.LicenseID)
		licenseCounts = append(licenseCounts, l.PackageCount)
		nonCompliant = append(nonCompliant, l.NonCompliantPackages)
		exempted = append(exempted, l.ExemptedPackages)
	}
	if err := batch.Append(r.RepairID, r.SBOMID, p.PackageSPDXIDs, p.PackageNames, p.PackageVersions,
		p.PackagePURLs, p.PackageLicenses, p.PackageLicenseSources, p.PackageDepths, p.LicenseDiscrepancy,
		p.RelSourceIndices, p.RelTargetIndices, p.RelTypes, licenseIDs, licenseCounts, nonCompliant,
		exempted, p.Cluster, p.Namespace, p.Project); err != nil {
		return fmt.Errorf("append repair payload: %w", err)
	}
	if err := batch.Send(); err != nil {
		return fmt.Errorf("write repair payload: %w", err)
	}
	columns := []string{"package_spdx_ids", "package_names", "package_versions", "package_purls",
		"package_licenses", "package_license_sources", "package_depths", "license_discrepancy",
		"rel_source_indices", "rel_target_indices", "rel_types"}
	assignments := make([]string, 0, len(columns))
	args := make([]any, 0, len(columns)+1)
	for _, column := range columns {
		assignments = append(assignments, column+" = (SELECT "+column+" FROM crypto_repair_payload WHERE repair_id = ? LIMIT 1)")
		args = append(args, r.RepairID)
	}
	args = append(args, r.SBOMID)
	if err := c.Conn.Exec(ctx, "ALTER TABLE sbom_packages UPDATE "+strings.Join(assignments, ", ")+
		" WHERE sbom_id = ? SETTINGS mutations_sync = 2", args...); err != nil {
		return fmt.Errorf("repair package snapshot: %w", err)
	}
	for _, l := range r.Licenses {
		if l.PackageCount == 0 {
			err = c.Conn.Exec(ctx, `ALTER TABLE license_compliance DELETE WHERE sbom_id = ? AND license_id = ?
				SETTINGS mutations_sync = 2`, r.SBOMID, l.LicenseID)
		} else {
			err = c.Conn.Exec(ctx, `ALTER TABLE license_compliance UPDATE
				package_count = (SELECT license_counts[indexOf(license_ids, ?)] FROM crypto_repair_payload WHERE repair_id = ? LIMIT 1),
				non_compliant_packages = (SELECT license_non_compliant[indexOf(license_ids, ?)] FROM crypto_repair_payload WHERE repair_id = ? LIMIT 1),
				exempted_packages = (SELECT license_exempted[indexOf(license_ids, ?)] FROM crypto_repair_payload WHERE repair_id = ? LIMIT 1)
				WHERE sbom_id = ? AND license_id = ? SETTINGS mutations_sync = 2`,
				l.LicenseID, r.RepairID, l.LicenseID, r.RepairID, l.LicenseID, r.RepairID, r.SBOMID, l.LicenseID)
		}
		if err != nil {
			return fmt.Errorf("repair license aggregate: %w", err)
		}
	}
	for _, f := range r.Findings {
		if f.Delete {
			err = c.Conn.Exec(ctx, `ALTER TABLE vulnerabilities DELETE WHERE sbom_id = ? AND purl = ?
				SETTINGS mutations_sync = 2`, r.SBOMID, f.PURL)
		} else {
			err = c.Conn.Exec(ctx, `ALTER TABLE vulnerabilities UPDATE dependency_depth = ?
				WHERE sbom_id = ? AND purl = ? SETTINGS mutations_sync = 2`, f.Depth, r.SBOMID, f.PURL)
		}
		if err != nil {
			return fmt.Errorf("repair vulnerability findings: %w", err)
		}
	}
	if err := c.Conn.Exec(ctx, `ALTER TABLE sboms UPDATE quality_score = ?, quality_flags = ?
		WHERE sbom_id = ? SETTINGS mutations_sync = 2`, r.Quality, r.Flags, r.SBOMID); err != nil {
		return fmt.Errorf("repair document quality: %w", err)
	}
	if err := c.Conn.Exec(ctx, `ALTER TABLE crypto_repair_payload DELETE WHERE repair_id = ?
		SETTINGS mutations_sync = 2`, r.RepairID); err != nil {
		return fmt.Errorf("clear repair payload: %w", err)
	}
	return nil
}

func validateCryptoRepairRecord(r CryptoRepairRecord) error {
	p := r.Packages
	if r.RepairID == uuid.Nil || r.DatabaseID == uuid.Nil || r.SBOMID == uuid.Nil || p.SBOMID != r.SBOMID {
		return fmt.Errorf("invalid repair identifiers")
	}
	n := len(p.PackageNames)
	if len(p.PackageSPDXIDs) != n || len(p.PackageVersions) != n || len(p.PackagePURLs) != n ||
		len(p.PackageLicenses) != n || len(p.PackageDepths) != n ||
		(len(p.PackageLicenseSources) != 0 && len(p.PackageLicenseSources) != n) ||
		(len(p.LicenseDiscrepancy) != 0 && len(p.LicenseDiscrepancy) != n) ||
		len(p.RelSourceIndices) != len(p.RelTargetIndices) || len(p.RelSourceIndices) != len(p.RelTypes) {
		return fmt.Errorf("invalid repair package arrays")
	}
	for i := range p.RelSourceIndices {
		if uint64(p.RelSourceIndices[i]) >= uint64(n) || uint64(p.RelTargetIndices[i]) >= uint64(n) {
			return fmt.Errorf("invalid repair relationship")
		}
	}
	licenses := make(map[string]bool, len(r.Licenses))
	for _, l := range r.Licenses {
		if licenses[l.LicenseID] {
			return fmt.Errorf("duplicate repair license")
		}
		licenses[l.LicenseID] = true
	}
	for _, f := range r.Findings {
		if f.PURL == "" {
			return fmt.Errorf("invalid repair finding PURL")
		}
	}
	return nil
}
