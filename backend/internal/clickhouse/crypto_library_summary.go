package clickhouse

import (
	"context"
	"fmt"

	"github.com/seebom-labs/bomhort/backend/internal/cryptolibrary"
)

type CryptoLibrarySummaryItem struct {
	PackageVersion      string `json:"package_version"`
	ProjectCount        uint64 `json:"project_count"`
	DocumentCount       uint64 `json:"document_count"`
	OpenVulnerabilities uint64 `json:"open_vulnerabilities"`
	cryptolibrary.Assessment
}

type CryptoLibrarySummary struct {
	Data     []CryptoLibrarySummaryItem `json:"data"`
	Total    uint64                     `json:"total"`
	Page     uint64                     `json:"page"`
	PageSize uint64                     `json:"page_size"`
}

// QueryCryptoLibrarySummary groups distinct package identities and versions;
// vulnerability counts are per document and PURL, not globally unique CVEs.
func (c *Client) QueryCryptoLibrarySummary(ctx context.Context, catalog *cryptolibrary.Catalog, filters CryptoLibraryFilters, page, pageSize uint64) (*CryptoLibrarySummary, error) {
	result := &CryptoLibrarySummary{Data: []CryptoLibrarySummaryItem{}, Page: page, PageSize: pageSize}
	if len(catalog.Keys()) == 0 {
		return result, nil
	}
	from, args := cryptoLibraryFrom(catalog, filters)
	groups := `SELECT ` + cryptoLibraryIdentity + ` AS library_key, p.package_versions[idx] AS package_version` + from + ` GROUP BY library_key, package_version`
	if err := c.Conn.QueryRow(ctx, `SELECT count() FROM (`+groups+`)`, args...).Scan(&result.Total); err != nil {
		return nil, fmt.Errorf("count crypto library groups: %w", err)
	}
	if page == 0 || pageSize == 0 || page-1 > ^uint64(0)/pageSize {
		return result, nil
	}
	rows, err := c.Conn.Query(ctx, `SELECT `+cryptoLibraryIdentity+` AS library_key, p.package_versions[idx] AS package_version,
		uniqExact(d.project_name), uniqExact(d.sbom_id), any(p.package_purls[idx]), uniqExact(p.package_purls[idx])`+
		from+` GROUP BY library_key, package_version ORDER BY library_key, package_version LIMIT ? OFFSET ?`,
		append(args, pageSize, (page-1)*pageSize)...)
	if err != nil {
		return nil, fmt.Errorf("query crypto library groups: %w", err)
	}
	keys := make([]string, 0, pageSize)
	versions := make([]string, 0, pageSize)
	for rows.Next() {
		var key, purl string
		var variants uint64
		var item CryptoLibrarySummaryItem
		if err := rows.Scan(&key, &item.PackageVersion, &item.ProjectCount, &item.DocumentCount, &purl, &variants); err != nil {
			rows.Close()
			return nil, fmt.Errorf("scan crypto library group: %w", err)
		}
		var ok bool
		item.Assessment, ok = catalog.Match(purl, item.PackageVersion)
		if !ok {
			rows.Close()
			return nil, fmt.Errorf("crypto library group returned unmatched PURL")
		}
		if variants > 1 {
			item.PQCCapability = "unknown"
			item.Reason = "multiple PURLs in group; inspect individual declarations"
		}
		keys = append(keys, key)
		versions = append(versions, item.PackageVersion)
		result.Data = append(result.Data, item)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, fmt.Errorf("read crypto library groups: %w", err)
	}
	if err := rows.Close(); err != nil {
		return nil, fmt.Errorf("close crypto library groups: %w", err)
	}
	if len(result.Data) == 0 {
		return result, nil
	}

	matching := `SELECT DISTINCT d.sbom_id AS sbom_id, p.package_purls[idx] AS purl,
		` + cryptoLibraryIdentity + ` AS library_key, p.package_versions[idx] AS package_version` +
		from + ` AND has(?, ` + cryptoLibraryIdentity + `) AND has(?, p.package_versions[idx])`
	countRows, err := c.Conn.Query(ctx, `WITH matching AS (`+matching+`)
		SELECT m.library_key, m.package_version, count()
		FROM matching AS m
		INNER JOIN (
			SELECT sbom_id, vuln_id, purl FROM vulnerabilities FINAL
			WHERE sbom_id IN (SELECT sbom_id FROM matching)
			ORDER BY severity ASC, discovered_at DESC
			LIMIT 1 BY sbom_id, vuln_id, purl
		) AS v ON v.sbom_id = m.sbom_id AND v.purl = m.purl
		LEFT JOIN (
			SELECT f.sbom_id AS sbom_id, f.vuln_id AS vuln_id, f.purl AS purl,
				argMax(s.status, s.vex_timestamp) AS vex_status
			FROM (
				SELECT DISTINCT sbom_id, vuln_id, purl, arrayJoin(arrayConcat([vuln_id], aliases)) AS match_id
				FROM vulnerabilities FINAL WHERE sbom_id IN (SELECT sbom_id FROM matching)
			) AS f
			INNER JOIN (SELECT * FROM vex_statements FINAL WHERE sbom_id IN (SELECT toString(sbom_id) FROM matching)) AS s
				ON s.vuln_id = f.match_id AND s.sbom_id = toString(f.sbom_id)
			WHERE s.product_purl = f.purl OR s.product_purl = '*'
			GROUP BY f.sbom_id, f.vuln_id, f.purl
		) AS vx ON vx.sbom_id = v.sbom_id AND vx.vuln_id = v.vuln_id AND vx.purl = v.purl
		WHERE ifNull(vx.vex_status, '') != 'not_affected'
		GROUP BY m.library_key, m.package_version`, append(args, keys, versions)...)
	if err != nil {
		return nil, fmt.Errorf("query crypto library group vulnerabilities: %w", err)
	}
	defer countRows.Close()
	counts := make(map[[2]string]uint64)
	for countRows.Next() {
		var key, version string
		var count uint64
		if err := countRows.Scan(&key, &version, &count); err != nil {
			return nil, fmt.Errorf("scan crypto library group vulnerabilities: %w", err)
		}
		counts[[2]string{key, version}] = count
	}
	if err := countRows.Err(); err != nil {
		return nil, fmt.Errorf("read crypto library group vulnerabilities: %w", err)
	}
	for i := range result.Data {
		result.Data[i].OpenVulnerabilities = counts[[2]string{keys[i], versions[i]}]
	}
	return result, nil
}
