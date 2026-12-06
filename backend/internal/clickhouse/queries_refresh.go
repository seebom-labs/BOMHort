package clickhouse

import (
	"context"
	"fmt"
	"time"

	"github.com/google/uuid"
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

// QueryLastRefreshTime returns the timestamp of the most recent completed CVE
// refresh, or the zero time when there has been none.
//
// cve_refresh_log is a plain MergeTree, so it is read without FINAL (#669).
func (c *Client) QueryLastRefreshTime(ctx context.Context) (time.Time, error) {
	var t time.Time
	if err := c.Conn.QueryRow(ctx, `
		SELECT max(finished_at) FROM cve_refresh_log WHERE status = 'completed'
	`).Scan(&t); err != nil {
		return time.Time{}, fmt.Errorf("query last refresh time: %w", err)
	}
	// max() over no rows is the DateTime default, 1970-01-01, not NULL.
	if t.Unix() <= 0 {
		return time.Time{}, nil
	}
	return t, nil
}
