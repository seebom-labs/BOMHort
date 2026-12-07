package clickhouse

import (
	"context"
	"fmt"
	"time"

	"github.com/google/uuid"

	"github.com/seebom-labs/bomhort/backend/pkg/models"
)

// RefreshLog represents a CVE refresh run.
type RefreshLog struct {
	RefreshID     uuid.UUID
	StartedAt     time.Time
	FinishedAt    time.Time
	PURLsChecked  uint64
	NewVulnsFound uint64
	Status        string // running, completed, failed
}

// SBOMRef is a lightweight reference to an SBOM (id + source_file).
type SBOMRef struct {
	SBOMID     uuid.UUID
	SourceFile string
	// DependencyDepth is the smallest depth of the queried PURL in this SBOM
	// (depgraph.Unknown for SBOMs ingested before depths were recorded).
	DependencyDepth uint16
	// Ownership of the SBOM; copied onto refresher findings so scoped views
	// see CVEs disclosed after ingest (#480).
	Cluster, Namespace, Project string
	ImageDigest                 string
}

// QueryDistinctPURLs returns all unique PURLs across all ingested SBOMs.
func (c *Client) QueryDistinctPURLs(ctx context.Context) ([]string, error) {
	rows, err := c.Conn.Query(ctx, `
		SELECT DISTINCT purl
		FROM (
			SELECT arrayJoin(package_purls) AS purl
			FROM sbom_packages FINAL
		)
		WHERE purl != ''
	`)
	if err != nil {
		return nil, fmt.Errorf("failed to query distinct PURLs: %w", err)
	}
	defer rows.Close()

	var purls []string
	for rows.Next() {
		var purl string
		if err := rows.Scan(&purl); err != nil {
			return nil, fmt.Errorf("failed to scan PURL: %w", err)
		}
		purls = append(purls, purl)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("rows error: %w", err)
	}
	return purls, nil
}

// QueryExistingVulnKeys returns a set of existing (vuln_id, purl) pairs for deduplication.
func (c *Client) QueryExistingVulnKeys(ctx context.Context) (map[string]struct{}, error) {
	rows, err := c.Conn.Query(ctx, `
		SELECT DISTINCT vuln_id, purl
		FROM vulnerabilities FINAL
	`)
	if err != nil {
		return nil, fmt.Errorf("failed to query existing vuln keys: %w", err)
	}
	defer rows.Close()

	keys := make(map[string]struct{})
	for rows.Next() {
		var vulnID, purl string
		if err := rows.Scan(&vulnID, &purl); err != nil {
			return nil, fmt.Errorf("failed to scan vuln key: %w", err)
		}
		keys[vulnID+"\x00"+purl] = struct{}{}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("rows error: %w", err)
	}
	return keys, nil
}

// QuerySBOMsByPURLs maps each given PURL to the SBOMs containing it, with
// the shortest dependency depth per SBOM. One scan for the whole batch
// instead of one per PURL (#486); callers chunk purls to a few thousand.
func (c *Client) QuerySBOMsByPURLs(ctx context.Context, purls []string) (map[string][]SBOMRef, error) {
	rows, err := c.Conn.Query(ctx, `
		SELECT sbom_id, source_file, cluster, namespace, project, image_digest, purl, min(depth) AS dependency_depth
		FROM sbom_packages FINAL
		ARRAY JOIN package_purls AS purl, arrayResize(package_depths, length(package_purls), 65535) AS depth
		WHERE purl IN (?)
		GROUP BY sbom_id, source_file, cluster, namespace, project, image_digest, purl
	`, purls)
	if err != nil {
		return nil, fmt.Errorf("failed to query SBOMs by PURLs: %w", err)
	}
	defer rows.Close()

	refs := make(map[string][]SBOMRef, len(purls))
	for rows.Next() {
		var ref SBOMRef
		var purl string
		if err := rows.Scan(&ref.SBOMID, &ref.SourceFile, &ref.Cluster, &ref.Namespace, &ref.Project, &ref.ImageDigest, &purl, &ref.DependencyDepth); err != nil {
			return nil, fmt.Errorf("failed to scan SBOM ref: %w", err)
		}
		refs[purl] = append(refs[purl], ref)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("rows error: %w", err)
	}
	return refs, nil
}

// InsertRefreshLog writes a CVE refresh log entry.
func (c *Client) InsertRefreshLog(ctx context.Context, log RefreshLog) error {
	return c.Conn.Exec(ctx, `
		INSERT INTO cve_refresh_log (refresh_id, started_at, finished_at, purls_checked, new_vulns_found, status)
		VALUES (?, ?, ?, ?, ?, ?)
	`, log.RefreshID, log.StartedAt, log.FinishedAt, log.PURLsChecked, log.NewVulnsFound, log.Status)
}

// CVSSBackfillCursor marks the last primary-key tuple (sbom_id, vuln_id, purl)
// scanned by QueryVulnerabilitiesNeedingCVSSBackfillPage.
type CVSSBackfillCursor struct {
	SBOMID uuid.UUID
	VulnID string
	PURL   string
}

// HasDataMigration reports whether a named one-off backfill has already been
// recorded in data_migrations.
func (c *Client) HasDataMigration(ctx context.Context, name string) (bool, error) {
	var count uint64
	if err := c.Conn.QueryRow(ctx,
		`SELECT count() FROM data_migrations FINAL WHERE name = ?`,
		name,
	).Scan(&count); err != nil {
		return false, fmt.Errorf("failed to query data_migrations for %q: %w", name, err)
	}
	return count > 0, nil
}

// RecordDataMigration marks a one-off backfill as completed in data_migrations.
func (c *Client) RecordDataMigration(ctx context.Context, name string) error {
	if err := c.Conn.Exec(ctx,
		`INSERT INTO data_migrations (name) VALUES (?)`,
		name,
	); err != nil {
		return fmt.Errorf("failed to record data_migration %q: %w", name, err)
	}
	return nil
}

// QueryVulnerabilitiesNeedingCVSSBackfillPage returns up to limit stored
// vulnerability rows ordered by primary key (sbom_id, vuln_id, purl) strictly
// after cursor (or from the start when cursor is nil) whose CVSS score is 0 or
// whose CVSS version is 4.0 (so upgraded CVSS 4.0 rows get both their
// macrovector score and their v4 severity bucket reconciled). Every column of
// vulnerabilities is returned so re-inserting updated rows into the
// ReplacingMergeTree preserves all existing metadata.
func (c *Client) QueryVulnerabilitiesNeedingCVSSBackfillPage(ctx context.Context, cursor *CVSSBackfillCursor, limit int) ([]models.Vulnerability, error) {
	if limit <= 0 {
		limit = 1000
	}
	var (
		useCursor   uint8
		afterSBOMID uuid.UUID
		afterVulnID string
		afterPURL   string
	)
	if cursor != nil {
		useCursor = 1
		afterSBOMID = cursor.SBOMID
		afterVulnID = cursor.VulnID
		afterPURL = cursor.PURL
	}

	rows, err := c.Conn.Query(ctx, `
		SELECT
			discovered_at, sbom_id, source_file, purl, vuln_id,
			severity, cvss_score, cvss_vector, cvss_version,
			summary, affected_versions, fixed_version, osv_json, aliases,
			cwe_ids,
			dependency_depth,
			advisory_source, advisory_status, component_location,
			cluster, namespace, project,
			image_digest,
			reachability, evidence_source, evidence_ref, evidence_at
		FROM vulnerabilities FINAL
		WHERE osv_json != ''
			AND (cvss_score = 0 OR cvss_version = '4.0' OR position(osv_json, 'CVSS_V4') > 0 OR position(osv_json, 'CVSS:4.0/') > 0)
			AND (? = 0 OR (sbom_id, vuln_id, purl) > (?, ?, ?))
		ORDER BY sbom_id, vuln_id, purl
		LIMIT ?
	`, useCursor, afterSBOMID, afterVulnID, afterPURL, limit)
	if err != nil {
		return nil, fmt.Errorf("failed to query vulnerabilities needing CVSS backfill: %w", err)
	}
	defer rows.Close()

	out := make([]models.Vulnerability, 0, limit)
	for rows.Next() {
		var v models.Vulnerability
		if err := rows.Scan(
			&v.DiscoveredAt,
			&v.SBOMID,
			&v.SourceFile,
			&v.PURL,
			&v.VulnID,
			&v.Severity,
			&v.CVSSScore,
			&v.CVSSVector,
			&v.CVSSVersion,
			&v.Summary,
			&v.AffectedVersions,
			&v.FixedVersion,
			&v.OSVJSON,
			&v.Aliases,
			&v.CWEIDs,
			&v.DependencyDepth,
			&v.AdvisorySource,
			&v.AdvisoryStatus,
			&v.ComponentLocation,
			&v.Cluster,
			&v.Namespace,
			&v.Project,
			&v.ImageDigest,
			&v.Reachability,
			&v.EvidenceSource,
			&v.EvidenceRef,
			&v.EvidenceAt,
		); err != nil {
			return nil, fmt.Errorf("failed to scan vulnerability for CVSS backfill: %w", err)
		}
		out = append(out, v)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("rows error during CVSS backfill query: %w", err)
	}
	return out, nil
}

// QueryLastRefreshTime returns the timestamp of the most recent completed CVE refresh.
func (c *Client) QueryLastRefreshTime(ctx context.Context) (time.Time, error) {
	var t time.Time
	err := c.Conn.QueryRow(ctx, `
		SELECT max(finished_at) FROM cve_refresh_log FINAL WHERE status = 'completed'
	`).Scan(&t)
	if err != nil {
		return time.Time{}, nil // Not an error – just no refresh yet.
	}
	return t, nil
}
