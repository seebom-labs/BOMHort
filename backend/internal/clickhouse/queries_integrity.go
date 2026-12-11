package clickhouse

import (
	"context"
	"fmt"
	"strings"

	"github.com/seebom-labs/bomhort/backend/pkg/dto"
)

// IntegrityFilter scopes the package integrity views (#516). Status, when set,
// is one integrity.Status value; the handler validates it.
type IntegrityFilter struct {
	SBOMID    string
	Project   string
	Cluster   string
	Namespace string
	Status    string
}

// integrityPackages is the per-package source of the integrity views: one row
// per package, with package_integrity padded to 'unchecked' for rows ingested
// before migration 039.
func integrityPackages(f IntegrityFilter) (string, []any) {
	var conditions []string
	var args []any
	for _, c := range []struct{ column, value string }{
		{"sbom_id", f.SBOMID}, {"project", f.Project}, {"cluster", f.Cluster}, {"namespace", f.Namespace},
	} {
		if c.value != "" {
			conditions = append(conditions, c.column+" = ?")
			args = append(args, c.value)
		}
	}
	where := ""
	if len(conditions) > 0 {
		where = "WHERE " + strings.Join(conditions, " AND ")
	}
	statusWhere := ""
	if f.Status != "" {
		statusWhere = "WHERE status = ?"
		args = append(args, f.Status)
	}
	return fmt.Sprintf(`
		FROM (
			SELECT
				sbom_id, project,
				package_names, package_versions, package_purls,
				if(length(package_hashes) = length(package_names),
				   package_hashes,
				   arrayResize(CAST([], 'Array(String)'), length(package_names), '')) AS hashes,
				if(length(package_integrity) = length(package_names),
				   package_integrity,
				   arrayResize(CAST([], 'Array(LowCardinality(String))'), length(package_names), 'unchecked')) AS statuses
			FROM sbom_packages FINAL
			%s
		) AS p
		ARRAY JOIN
			package_names AS name,
			package_versions AS ver,
			package_purls AS purl,
			hashes AS hash,
			statuses AS status
		%s
	`, where, statusWhere), args
}

// QueryPackageIntegrity lists packages with their integrity status, problems
// first: mismatches, then unverifiable, then the rest.
func (c *Client) QueryPackageIntegrity(ctx context.Context, f IntegrityFilter, page, pageSize uint64) (*dto.PaginatedResponse[dto.PackageIntegrityItem], error) {
	if page == 0 {
		page = 1
	}
	if pageSize == 0 {
		pageSize = 50
	}
	if pageSize > 500 {
		pageSize = 500
	}
	from, args := integrityPackages(f)

	var total uint64
	if err := c.Conn.QueryRow(ctx, "SELECT count() "+from, args...).Scan(&total); err != nil {
		return nil, fmt.Errorf("failed to count package integrity: %w", err)
	}

	query := `
		SELECT toString(p.sbom_id), coalesce(s.document_name, ''), p.project,
		       name, ver, purl, hash, status
		FROM (SELECT sbom_id, project, name, ver, purl, hash, status ` + from + `) AS p
		LEFT JOIN (SELECT sbom_id, document_name FROM sboms FINAL) AS s ON p.sbom_id = s.sbom_id
		ORDER BY indexOf(['mismatch', 'unverifiable', 'unchecked', 'verified'], status), s.document_name, name, ver
		LIMIT ? OFFSET ?`
	rows, err := c.Conn.Query(ctx, query, append(args, pageSize, (page-1)*pageSize)...)
	if err != nil {
		return nil, fmt.Errorf("failed to query package integrity: %w", err)
	}
	defer rows.Close()

	items := []dto.PackageIntegrityItem{}
	for rows.Next() {
		var item dto.PackageIntegrityItem
		if err := rows.Scan(&item.SBOMID, &item.DocumentName, &item.Project,
			&item.PackageName, &item.PackageVersion, &item.PURL, &item.Hash, &item.Integrity); err != nil {
			return nil, fmt.Errorf("failed to scan package integrity row: %w", err)
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return &dto.PaginatedResponse[dto.PackageIntegrityItem]{Data: items, Total: total, Page: page, PageSize: pageSize}, nil
}

// QueryPackageIntegritySummary counts packages per integrity status. Every
// status is present in the result, with 0 when no package has it.
func (c *Client) QueryPackageIntegritySummary(ctx context.Context, f IntegrityFilter) (map[string]uint64, error) {
	f.Status = ""
	from, args := integrityPackages(f)
	counts := map[string]uint64{"verified": 0, "mismatch": 0, "unverifiable": 0, "unchecked": 0}
	rows, err := c.Conn.Query(ctx, "SELECT toString(status), count() "+from+" GROUP BY status", args...)
	if err != nil {
		return nil, fmt.Errorf("failed to summarise package integrity: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var status string
		var n uint64
		if err := rows.Scan(&status, &n); err != nil {
			return nil, fmt.Errorf("failed to scan package integrity summary: %w", err)
		}
		counts[status] = n
	}
	return counts, rows.Err()
}
