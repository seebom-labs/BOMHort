package clickhouse

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/seebom-labs/bomhort/backend/pkg/dto"
)

// QueryClusters returns a list of all known clusters with summary statistics.
func (c *Client) QueryClusters(ctx context.Context) ([]dto.ClusterListItem, error) {
	rows, err := c.Conn.Query(ctx, `
		SELECT
			s.cluster,
			s.sbom_count,
			coalesce(p.pkg_count, 0) AS package_count,
			coalesce(v.vuln_count, 0) AS vuln_count,
			s.last_ingested
		FROM (
			SELECT cluster, count() AS sbom_count, max(ingested_at) AS last_ingested
			FROM sboms FINAL
			GROUP BY cluster
		) s
		LEFT JOIN (
			SELECT cluster, sum(length(package_names)) AS pkg_count
			FROM sbom_packages FINAL
			GROUP BY cluster
		) p ON s.cluster = p.cluster
		LEFT JOIN (
			SELECT cluster, count() AS vuln_count
			FROM vulnerabilities FINAL
			GROUP BY cluster
		) v ON s.cluster = v.cluster
		ORDER BY s.sbom_count DESC
	`)
	if err != nil {
		return nil, fmt.Errorf("failed to query clusters: %w", err)
	}
	defer rows.Close()

	var items []dto.ClusterListItem
	for rows.Next() {
		var item dto.ClusterListItem
		var lastIngested time.Time
		if err := rows.Scan(&item.Name, &item.SBOMCount, &item.PackageCount, &item.VulnCount, &lastIngested); err != nil {
			return nil, fmt.Errorf("failed to scan cluster row: %w", err)
		}
		if !lastIngested.IsZero() {
			item.LastIngested = lastIngested.Format(time.RFC3339)
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("rows error: %w", err)
	}

	if items == nil {
		items = []dto.ClusterListItem{}
	}
	return items, nil
}

// QueryClusterStats returns detailed statistics for a specific cluster.
func (c *Client) QueryClusterStats(ctx context.Context, cluster string) (*dto.ClusterStats, error) {
	stats := &dto.ClusterStats{
		Cluster:          cluster,
		LicenseBreakdown: make(map[string]uint64),
	}

	// Total SBOMs for this cluster.
	var lastIngested time.Time
	err := c.Conn.QueryRow(ctx,
		"SELECT count(), max(ingested_at) FROM sboms FINAL WHERE cluster = ?", cluster).
		Scan(&stats.TotalSBOMs, &lastIngested)
	if err != nil {
		return nil, fmt.Errorf("failed to query cluster sbom count: %w", err)
	}
	if !lastIngested.IsZero() {
		stats.LastIngested = lastIngested.Format(time.RFC3339)
	}

	// Total packages.
	if err := c.Conn.QueryRow(ctx,
		"SELECT sum(length(package_names)) FROM sbom_packages FINAL WHERE cluster = ?", cluster).
		Scan(&stats.TotalPackages); err != nil {
		return nil, fmt.Errorf("failed to count cluster packages: %w", err)
	}

	// Vulnerability counts by severity.
	if err := c.Conn.QueryRow(ctx,
		"SELECT count() FROM vulnerabilities FINAL WHERE cluster = ?", cluster).
		Scan(&stats.TotalVulnerabilities); err != nil {
		return nil, fmt.Errorf("failed to count cluster vulnerabilities: %w", err)
	}

	sevRows, err := c.Conn.Query(ctx,
		"SELECT severity, count() AS cnt FROM vulnerabilities FINAL WHERE cluster = ? GROUP BY severity", cluster)
	if err != nil {
		return nil, fmt.Errorf("failed to query cluster severity breakdown: %w", err)
	}
	defer sevRows.Close()

	for sevRows.Next() {
		var severity string
		var cnt uint64
		if err := sevRows.Scan(&severity, &cnt); err != nil {
			return nil, fmt.Errorf("failed to scan severity row: %w", err)
		}
		switch severity {
		case "CRITICAL":
			stats.CriticalVulns = cnt
		case "HIGH":
			stats.HighVulns = cnt
		case "MEDIUM":
			stats.MediumVulns = cnt
		case "LOW":
			stats.LowVulns = cnt
		}
	}

	// License breakdown.
	licRows, err := c.Conn.Query(ctx,
		"SELECT category, sum(package_count) AS cnt FROM license_compliance FINAL WHERE cluster = ? GROUP BY category", cluster)
	if err != nil {
		return nil, fmt.Errorf("failed to query cluster license breakdown: %w", err)
	}
	defer licRows.Close()

	for licRows.Next() {
		var category string
		var cnt uint64
		if err := licRows.Scan(&category, &cnt); err != nil {
			return nil, fmt.Errorf("failed to scan license row: %w", err)
		}
		stats.LicenseBreakdown[category] = cnt
	}

	return stats, nil
}

// QueryClusterSBOMs returns a paginated list of SBOMs for a specific cluster.
func (c *Client) QueryClusterSBOMs(ctx context.Context, cluster string, page, pageSize uint64, origin, workloadKind, workloadName, workloadUID string) (*dto.PaginatedResponse[dto.SBOMListItem], error) {
	if page == 0 {
		page = 1
	}
	offset := (page - 1) * pageSize

	var conds []string
	var whereArgs []interface{}
	conds = append(conds, "s.cluster = ?")
	whereArgs = append(whereArgs, cluster)
	if origin != "" {
		conds = append(conds, "s.origin = ?")
		whereArgs = append(whereArgs, origin)
	}
	if workloadKind != "" {
		conds = append(conds, "s.workload_kind = ?")
		whereArgs = append(whereArgs, workloadKind)
	}
	if workloadName != "" {
		conds = append(conds, "s.workload_name = ?")
		whereArgs = append(whereArgs, workloadName)
	}
	if workloadUID != "" {
		conds = append(conds, "s.workload_uid = ?")
		whereArgs = append(whereArgs, workloadUID)
	}
	whereClause := "WHERE " + strings.Join(conds, " AND ")

	// Total count for this cluster.
	var total uint64
	countQuery := "SELECT count() FROM (SELECT * FROM sboms FINAL) AS s " + whereClause
	if err := c.Conn.QueryRow(ctx, countQuery, whereArgs...).Scan(&total); err != nil {
		return nil, fmt.Errorf("failed to count cluster sboms: %w", err)
	}

	query := fmt.Sprintf(`
		SELECT
			s.sbom_id,
			s.source_file,
			s.spdx_version,
			s.document_name,
			coalesce(p.pkg_count, 0) AS package_count,
			coalesce(v.vuln_count, 0) AS vuln_count,
			s.ingested_at,
			s.source_repo,
			s.source_ref,
			s.cluster,
			s.namespace,
			s.project,
			s.origin,
			s.image_ref,
			s.image_digest,
			s.workload_kind,
			s.workload_name,
			s.workload_uid
		FROM (SELECT * FROM sboms FINAL) AS s
		LEFT JOIN (
			SELECT sbom_id, sum(length(package_names)) AS pkg_count
			FROM sbom_packages FINAL
			WHERE cluster = ?
			GROUP BY sbom_id
		) p ON s.sbom_id = p.sbom_id
		LEFT JOIN (
			SELECT sbom_id, count() AS vuln_count
			FROM vulnerabilities FINAL
			WHERE cluster = ?
			GROUP BY sbom_id
		) v ON s.sbom_id = v.sbom_id
		%s
		ORDER BY s.ingested_at DESC
		LIMIT ? OFFSET ?
	`, whereClause)

	args := append([]interface{}{cluster, cluster}, whereArgs...)
	args = append(args, pageSize, offset)
	rows, err := c.Conn.Query(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("failed to query cluster sboms: %w", err)
	}
	defer rows.Close()

	var items []dto.SBOMListItem
	for rows.Next() {
		var item dto.SBOMListItem
		var ingestedAt time.Time
		if err := rows.Scan(&item.SBOMID, &item.SourceFile, &item.SPDXVersion,
			&item.DocumentName, &item.PackageCount, &item.VulnCount, &ingestedAt,
			&item.SourceRepo, &item.SourceRef,
			&item.Cluster, &item.Namespace, &item.Project, &item.Origin,
			&item.ImageRef, &item.ImageDigest,
			&item.WorkloadKind, &item.WorkloadName, &item.WorkloadUID); err != nil {
			return nil, fmt.Errorf("failed to scan cluster sbom row: %w", err)
		}
		item.IngestedAt = ingestedAt.Format(time.RFC3339)
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("rows error: %w", err)
	}

	if items == nil {
		items = []dto.SBOMListItem{}
	}

	if err := rows.Close(); err != nil {
		return nil, fmt.Errorf("close cluster sbom rows: %w", err)
	}
	if err := c.addCryptoListCounts(ctx, items); err != nil {
		return nil, err
	}

	return &dto.PaginatedResponse[dto.SBOMListItem]{
		Data:     items,
		Total:    total,
		Page:     page,
		PageSize: pageSize,
	}, nil
}

// Ping checks the ClickHouse connection health.
func (c *Client) Ping(ctx context.Context) error {
	return c.Conn.Ping(ctx)
}
