package clickhouse

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/seebom-labs/bomhort/backend/pkg/dto"
)

// QueryComplianceReport returns aggregated license compliance rows filtered by
// the ownership/origin predicates in f.
func (c *Client) QueryComplianceReport(ctx context.Context, f VulnFilter) ([]dto.LicenseComplianceItem, error) {
	where, args := ownerWhere(f, false)
	rows, err := c.Conn.Query(ctx, `
		SELECT
			lc.license_id,
			lc.category,
			sum(lc.package_count) AS total_packages,
			arrayDistinct(groupArrayArray(lc.non_compliant_packages)) AS all_non_compliant,
			arrayDistinct(groupArrayArray(lc.exempted_packages)) AS all_exempted,
			any(lc.exemption_reason) AS exemption_reason,
			count(DISTINCT lc.sbom_id) AS sbom_count
		FROM (SELECT * FROM license_compliance FINAL`+where+`) AS lc
		GROUP BY lc.license_id, lc.category
		ORDER BY total_packages DESC, lc.license_id ASC
	`, args...)
	if err != nil {
		return nil, fmt.Errorf("failed to query compliance report: %w", err)
	}
	defer rows.Close()

	var items []dto.LicenseComplianceItem
	for rows.Next() {
		var item dto.LicenseComplianceItem
		var nonCompliant []string
		var exempted []string
		var exemptionReason string
		var sbomCount uint64
		if err := rows.Scan(&item.LicenseID, &item.Category, &item.PackageCount, &nonCompliant, &exempted, &exemptionReason, &sbomCount); err != nil {
			return nil, fmt.Errorf("failed to scan compliance report row: %w", err)
		}
		item.SBOMCount = int(sbomCount)
		if len(nonCompliant) > 0 {
			item.NonCompliantPackages = nonCompliant
		}
		if len(exempted) > 0 {
			item.ExemptedPackages = exempted
			item.ExemptionReason = exemptionReason
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("compliance report rows error: %w", err)
	}
	if items == nil {
		items = []dto.LicenseComplianceItem{}
	}
	return items, nil
}

// QuerySBOMInventoryReport returns all SBOMs matching f ordered newest first.
func (c *Client) QuerySBOMInventoryReport(ctx context.Context, f VulnFilter) ([]dto.SBOMListItem, error) {
	var preds []string
	var args []any
	for _, col := range []struct {
		vals []string
		sql  string
	}{
		{f.Clusters, "s.cluster IN (?)"},
		{f.Namespaces, "s.namespace IN (?)"},
		{f.Projects, "(" + projectKeyExpr + ") IN (?)"},
		{f.ParentMembers, "s.project_name IN (?)"},
		{f.Tags, "hasAny(s.tags, ?)"},
	} {
		if len(col.vals) > 0 {
			preds = append(preds, col.sql)
			args = append(args, col.vals)
		}
	}
	if f.Origin != "" {
		preds = append(preds, "s.origin = ?")
		args = append(args, f.Origin)
	}
	where := ""
	if len(preds) > 0 {
		where = " WHERE " + strings.Join(preds, " AND ")
	}

	rows, err := c.Conn.Query(ctx, `
		SELECT
			toString(s.sbom_id),
			s.source_file,
			s.document_name,
			s.document_version,
			s.origin,
			s.cluster,
			s.namespace,
			`+projectKeyExpr+` AS project,
			ifNull(p.pkg_count, 0) AS package_count,
			ifNull(v.vuln_count, 0) AS vuln_count,
			s.ingested_at
		FROM (SELECT * FROM sboms FINAL) AS s
		LEFT JOIN (
			SELECT sbom_id, length(package_names) AS pkg_count
			FROM sbom_packages FINAL
		) AS p ON s.sbom_id = p.sbom_id
		LEFT JOIN (
			SELECT sbom_id, count() AS vuln_count
			FROM vulnerabilities FINAL
			GROUP BY sbom_id
		) AS v ON s.sbom_id = v.sbom_id`+where+`
		ORDER BY s.ingested_at DESC, s.sbom_id ASC
	`, args...)
	if err != nil {
		return nil, fmt.Errorf("failed to query sbom inventory report: %w", err)
	}
	defer rows.Close()

	var items []dto.SBOMListItem
	for rows.Next() {
		var item dto.SBOMListItem
		var ingestedAt time.Time
		if err := rows.Scan(
			&item.SBOMID,
			&item.SourceFile,
			&item.DocumentName,
			&item.DocumentVersion,
			&item.Origin,
			&item.Cluster,
			&item.Namespace,
			&item.Project,
			&item.PackageCount,
			&item.VulnCount,
			&ingestedAt,
		); err != nil {
			return nil, fmt.Errorf("failed to scan sbom inventory row: %w", err)
		}
		item.IngestedAt = ingestedAt.UTC().Format(time.RFC3339)
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("sbom inventory rows error: %w", err)
	}
	if items == nil {
		items = []dto.SBOMListItem{}
	}
	return items, nil
}
