package clickhouse

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/seebom-labs/bomhort/backend/pkg/models"
)

type CryptoBackfillCandidate struct {
	ID                                        uuid.UUID
	Source, Hash, Cluster, Namespace, Project string
	LatestCryptoAt                            time.Time
}

// CryptoBackfillCandidates uses a stable cursor because completed entries
// disappear from the candidate set as the backfill proceeds.
func (c *Client) CryptoBackfillCandidates(ctx context.Context, after uuid.UUID, limit uint64, reinspect bool) ([]CryptoBackfillCandidate, error) {
	rows, err := c.Conn.Query(ctx, `
		SELECT s.sbom_id, s.source_file, s.sha256_hash, s.cluster, s.namespace, s.project, cd.latest
		FROM (SELECT * FROM sboms FINAL) AS s
		LEFT JOIN (SELECT sbom_id, max(ingested_at) AS latest, toUInt8(1) AS inspected
			FROM crypto_documents GROUP BY sbom_id) AS cd ON s.sbom_id = cd.sbom_id
		WHERE startsWith(s.spdx_version, 'CycloneDX')
		  AND s.sbom_id > ?
		  AND (? OR cd.inspected = 0)
		ORDER BY s.sbom_id LIMIT ?`, after, reinspect, limit)
	if err != nil {
		return nil, fmt.Errorf("query crypto backfill candidates: %w", err)
	}
	defer rows.Close()
	var candidates []CryptoBackfillCandidate
	for rows.Next() {
		var item CryptoBackfillCandidate
		if err := rows.Scan(&item.ID, &item.Source, &item.Hash, &item.Cluster, &item.Namespace, &item.Project, &item.LatestCryptoAt); err != nil {
			return nil, fmt.Errorf("scan crypto backfill candidate: %w", err)
		}
		item.Hash = strings.TrimRight(item.Hash, "\x00")
		candidates = append(candidates, item)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read crypto backfill candidates: %w", err)
	}
	return candidates, nil
}

// CryptoBackfillPackages reads the current package snapshot for an audit.
func (c *Client) CryptoBackfillPackages(ctx context.Context, id uuid.UUID) (*models.SBOMPackages, error) {
	var variants uint64
	err := c.Conn.QueryRow(ctx, `SELECT uniqExact(tuple(source_file, package_spdx_ids, package_names,
		package_versions, package_purls, package_licenses, package_license_sources, package_depths,
		license_discrepancy, rel_source_indices, rel_target_indices, rel_types, cluster, namespace, project, image_digest))
		FROM sbom_packages WHERE sbom_id = ? AND ingested_at =
		(SELECT max(ingested_at) FROM sbom_packages WHERE sbom_id = ?)`, id, id).Scan(&variants)
	if err != nil {
		return nil, fmt.Errorf("check backfill package snapshot versions: %w", err)
	}
	if variants > 1 {
		return nil, fmt.Errorf("conflicting package snapshots have the same latest timestamp")
	}
	rows, err := c.Conn.Query(ctx, `SELECT package_spdx_ids, package_names, package_versions, package_purls,
		package_licenses, package_license_sources, package_depths, license_discrepancy,
		rel_source_indices, rel_target_indices, rel_types, cluster, namespace, project
		FROM sbom_packages FINAL WHERE sbom_id = ? LIMIT 1`, id)
	if err != nil {
		return nil, fmt.Errorf("query backfill packages: %w", err)
	}
	defer rows.Close()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return nil, fmt.Errorf("read backfill packages: %w", err)
		}
		return nil, nil
	}
	p := &models.SBOMPackages{SBOMID: id}
	if err := rows.Scan(&p.PackageSPDXIDs, &p.PackageNames, &p.PackageVersions, &p.PackagePURLs,
		&p.PackageLicenses, &p.PackageLicenseSources, &p.PackageDepths, &p.LicenseDiscrepancy,
		&p.RelSourceIndices, &p.RelTargetIndices, &p.RelTypes, &p.Cluster, &p.Namespace, &p.Project); err != nil {
		return nil, fmt.Errorf("scan backfill packages: %w", err)
	}
	return p, nil
}

// CryptoBackfillLicenses reads stored decisions without reevaluating policy.
func (c *Client) CryptoBackfillLicenses(ctx context.Context, id uuid.UUID) ([]models.LicenseCompliance, error) {
	var conflicts uint64
	err := c.Conn.QueryRow(ctx, `SELECT count() FROM (
		SELECT license_id, checked_at, uniqExact(tuple(source_file, category, package_count, non_compliant_packages,
			exempted_packages, exemption_reason, cluster, namespace, project)) AS versions
		FROM license_compliance WHERE sbom_id = ?
		GROUP BY license_id, checked_at HAVING versions > 1)`, id).Scan(&conflicts)
	if err != nil {
		return nil, fmt.Errorf("check backfill license decision versions: %w", err)
	}
	if conflicts > 0 {
		return nil, fmt.Errorf("conflicting license decisions share a timestamp")
	}
	rows, err := c.Conn.Query(ctx, `SELECT checked_at, source_file, license_id, category, package_count,
		non_compliant_packages, exempted_packages, exemption_reason, cluster, namespace, project
		FROM license_compliance FINAL WHERE sbom_id = ?`, id)
	if err != nil {
		return nil, fmt.Errorf("query backfill license decisions: %w", err)
	}
	defer rows.Close()
	var result []models.LicenseCompliance
	for rows.Next() {
		item := models.LicenseCompliance{SBOMID: id}
		if err := rows.Scan(&item.CheckedAt, &item.SourceFile, &item.LicenseID, &item.Category, &item.PackageCount,
			&item.NonCompliantPackages, &item.ExemptedPackages, &item.ExemptionReason, &item.Cluster,
			&item.Namespace, &item.Project); err != nil {
			return nil, fmt.Errorf("scan backfill license decision: %w", err)
		}
		result = append(result, item)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read backfill license decisions: %w", err)
	}
	return result, nil
}

type CryptoBackfillVulnerability struct {
	PURL  string
	Depth uint16
	Count uint64
}

// CryptoBackfillVulnerabilities groups findings by PURL and stored depth for an audit.
func (c *Client) CryptoBackfillVulnerabilities(ctx context.Context, id uuid.UUID) ([]CryptoBackfillVulnerability, error) {
	rows, err := c.Conn.Query(ctx, `SELECT purl, dependency_depth, count()
		FROM vulnerabilities FINAL WHERE sbom_id = ? GROUP BY purl, dependency_depth`, id)
	if err != nil {
		return nil, fmt.Errorf("query backfill vulnerabilities: %w", err)
	}
	defer rows.Close()
	var result []CryptoBackfillVulnerability
	for rows.Next() {
		var item CryptoBackfillVulnerability
		if err := rows.Scan(&item.PURL, &item.Depth, &item.Count); err != nil {
			return nil, fmt.Errorf("scan backfill vulnerabilities: %w", err)
		}
		result = append(result, item)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read backfill vulnerabilities: %w", err)
	}
	return result, nil
}
