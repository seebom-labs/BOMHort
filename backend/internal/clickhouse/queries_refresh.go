package clickhouse

import (
	"context"
	"fmt"
	"time"

	ch "github.com/ClickHouse/clickhouse-go/v2"
	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"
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

// ExistingVulnKey returns the deduplication key for a vulnerability finding scoped to an SBOM.
func ExistingVulnKey(sbomID uuid.UUID, vulnID, purl string) string {
	return sbomID.String() + "\x00" + vulnID + "\x00" + purl
}

// QueryExistingVulnKeys returns stored primary (sbom_id, vuln_id, purl) keys for refresher deduplication.
func (c *Client) QueryExistingVulnKeys(ctx context.Context) (map[string]struct{}, error) {
	rows, err := c.Conn.Query(ctx, `
		SELECT DISTINCT sbom_id, vuln_id, purl
		FROM vulnerabilities FINAL
	`)
	if err != nil {
		return nil, fmt.Errorf("failed to query existing vuln keys: %w", err)
	}
	defer rows.Close()

	keys := make(map[string]struct{})
	for rows.Next() {
		var sbomID uuid.UUID
		var vulnID, purl string
		if err := rows.Scan(&sbomID, &vulnID, &purl); err != nil {
			return nil, fmt.Errorf("failed to scan vuln key: %w", err)
		}
		keys[ExistingVulnKey(sbomID, vulnID, purl)] = struct{}{}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("rows error: %w", err)
	}
	return keys, nil
}

// QueryExistingVulnAliasKeys returns stored (sbom_id, alias_id, purl) keys for advisory-feed matching.
func (c *Client) QueryExistingVulnAliasKeys(ctx context.Context) (map[string]struct{}, error) {
	rows, err := c.Conn.Query(ctx, `
		SELECT DISTINCT sbom_id, arrayJoin(aliases) AS alias_id, purl
		FROM vulnerabilities FINAL
		WHERE notEmpty(aliases)
	`)
	if err != nil {
		return nil, fmt.Errorf("failed to query existing vuln aliases: %w", err)
	}
	defer rows.Close()

	keys := make(map[string]struct{})
	for rows.Next() {
		var sbomID uuid.UUID
		var vulnID, purl string
		if err := rows.Scan(&sbomID, &vulnID, &purl); err != nil {
			return nil, fmt.Errorf("failed to scan vuln alias: %w", err)
		}
		keys[ExistingVulnKey(sbomID, vulnID, purl)] = struct{}{}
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

// CVSSBackfillKey identifies one row in vulnerabilities by its primary key
// (sbom_id, vuln_id, purl) and doubles as the keyset pagination cursor.
type CVSSBackfillKey struct {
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

// QueryCVSSBackfillKeysPage returns up to limit primary keys (sbom_id,
// vuln_id, purl) of vulnerabilities that may need CVSS score or v4 severity
// backfill, ordered by primary key strictly after after (or from the start
// when after is nil).
//
// Deliberately does not touch osv_json: reading only the primary-key and
// CVSS scalar columns keeps FINAL + ORDER BY memory low even on tables with
// hundreds of thousands of findings.
func (c *Client) QueryCVSSBackfillKeysPage(ctx context.Context, after *CVSSBackfillKey, limit int) ([]CVSSBackfillKey, error) {
	if limit <= 0 {
		limit = 1000
	}
	var (
		rows driver.Rows
		err  error
	)
	if after == nil {
		rows, err = c.Conn.Query(ctx, `
			SELECT sbom_id, vuln_id, purl
			FROM vulnerabilities FINAL
			WHERE cvss_score = 0 OR cvss_version = '4.0'
			ORDER BY sbom_id, vuln_id, purl
			LIMIT ?
		`, limit)
	} else {
		rows, err = c.Conn.Query(ctx, `
			SELECT sbom_id, vuln_id, purl
			FROM vulnerabilities FINAL
			WHERE (cvss_score = 0 OR cvss_version = '4.0')
				AND (sbom_id, vuln_id, purl) > (?, ?, ?)
			ORDER BY sbom_id, vuln_id, purl
			LIMIT ?
		`, after.SBOMID, after.VulnID, after.PURL, limit)
	}
	if err != nil {
		return nil, fmt.Errorf("failed to query CVSS backfill keys: %w", err)
	}
	defer rows.Close()

	out := make([]CVSSBackfillKey, 0, limit)
	for rows.Next() {
		var k CVSSBackfillKey
		if err := rows.Scan(&k.SBOMID, &k.VulnID, &k.PURL); err != nil {
			return nil, fmt.Errorf("failed to scan CVSS backfill key: %w", err)
		}
		out = append(out, k)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("rows error during CVSS backfill keys query: %w", err)
	}
	return out, nil
}

// QueryUpstreamBackfillKeysPage returns up to limit primary keys of findings
// with no CVE among their id and aliases: the rows of a distribution record
// whose upstream CVE id was not stored (#882). Findings a feed decided on top
// of an osv.dev hit are stored under the feed's name and are included;
// private advisories are not, because their ids must never be sent to
// osv.dev. Paged like QueryCVSSBackfillKeysPage and, like it, without reading
// osv_json.
func (c *Client) QueryUpstreamBackfillKeysPage(ctx context.Context, after *CVSSBackfillKey, limit int) ([]CVSSBackfillKey, error) {
	if limit <= 0 {
		limit = 1000
	}
	const candidates = `advisory_source != 'private'
			AND NOT startsWith(vuln_id, 'CVE-')
			AND NOT arrayExists(a -> startsWith(a, 'CVE-'), aliases)`
	var (
		rows driver.Rows
		err  error
	)
	if after == nil {
		rows, err = c.Conn.Query(ctx, `
			SELECT sbom_id, vuln_id, purl
			FROM vulnerabilities FINAL
			WHERE `+candidates+`
			ORDER BY sbom_id, vuln_id, purl
			LIMIT ?
		`, limit)
	} else {
		rows, err = c.Conn.Query(ctx, `
			SELECT sbom_id, vuln_id, purl
			FROM vulnerabilities FINAL
			WHERE `+candidates+`
				AND (sbom_id, vuln_id, purl) > (?, ?, ?)
			ORDER BY sbom_id, vuln_id, purl
			LIMIT ?
		`, after.SBOMID, after.VulnID, after.PURL, limit)
	}
	if err != nil {
		return nil, fmt.Errorf("failed to query upstream alias backfill keys: %w", err)
	}
	defer rows.Close()

	out := make([]CVSSBackfillKey, 0, limit)
	for rows.Next() {
		var k CVSSBackfillKey
		if err := rows.Scan(&k.SBOMID, &k.VulnID, &k.PURL); err != nil {
			return nil, fmt.Errorf("failed to scan upstream alias backfill key: %w", err)
		}
		out = append(out, k)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("rows error during upstream alias backfill keys query: %w", err)
	}
	return out, nil
}

// maxCVSSKeyBatchSQLBytes caps the interpolated `(sbom_id, vuln_id, purl) IN (...)`
// tuple list well below ClickHouse's default 256 KiB max_query_size. Normal
// 1,000-key pages (~100 KiB) execute as a single query; pages with unusually
// long PURLs split automatically.
const maxCVSSKeyBatchSQLBytes = 180 * 1024

// QueryVulnerabilitiesByKeys fetches full 27-column vulnerability rows for
// the given primary-key tuples so re-inserting updated
// rows into the ReplacingMergeTree preserves every column.
func (c *Client) QueryVulnerabilitiesByKeys(ctx context.Context, keys []CVSSBackfillKey) ([]models.Vulnerability, error) {
	if len(keys) == 0 {
		return nil, nil
	}
	out := make([]models.Vulnerability, 0, len(keys))
	for start := 0; start < len(keys); {
		end := start
		estBytes := 0
		for end < len(keys) {
			// ('<36-char-uuid>', '<vuln_id>', '<purl>'), ~ 50 + len(vuln_id) + len(purl)*2 worst-case escaping
			rowBytes := 56 + len(keys[end].VulnID)*2 + len(keys[end].PURL)*2
			if end > start && estBytes+rowBytes > maxCVSSKeyBatchSQLBytes {
				break
			}
			estBytes += rowBytes
			end++
		}
		tuples := make([]ch.GroupSet, end-start)
		for i, k := range keys[start:end] {
			tuples[i] = ch.GroupSet{Value: []any{k.SBOMID, k.VulnID, k.PURL}}
		}
		start = end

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
			WHERE (sbom_id, vuln_id, purl) IN (?)
		`, tuples)
		if err != nil {
			return nil, fmt.Errorf("failed to query vulnerabilities by keys for CVSS backfill: %w", err)
		}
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
				rows.Close()
				return nil, fmt.Errorf("failed to scan vulnerability for CVSS backfill: %w", err)
			}
			out = append(out, v)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return nil, fmt.Errorf("rows error during CVSS backfill row fetch: %w", err)
		}
		rows.Close()
	}
	return out, nil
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
