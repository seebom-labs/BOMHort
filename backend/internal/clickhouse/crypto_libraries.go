package clickhouse

import (
	"context"
	"fmt"

	"github.com/seebom-labs/bomhort/backend/internal/cryptolibrary"
)

type CryptoLibraryItem struct {
	Project             string `json:"project"`
	Version             string `json:"version"`
	SBOMID              string `json:"sbom_id"`
	SourceFile          string `json:"source_file"`
	Cluster             string `json:"cluster"`
	Namespace           string `json:"namespace"`
	PackageName         string `json:"package_name"`
	PackageVersion      string `json:"package_version"`
	PURL                string `json:"purl"`
	ProjectCount        uint64 `json:"project_count"`
	OpenVulnerabilities uint64 `json:"open_vulnerabilities"`
	cryptolibrary.Assessment
}

type CryptoLibraries struct {
	Data     []CryptoLibraryItem `json:"data"`
	Total    uint64              `json:"total"`
	Page     uint64              `json:"page"`
	PageSize uint64              `json:"page_size"`
}

type CryptoLibraryFilters struct {
	Project, Version, Cluster, Namespace, Tag string
	Historical                                bool
}

const cryptoLibraryIdentity = `lowerUTF8(decodeURLComponent(replaceRegexpAll(pkg.4, '[@?#].*$', '')))`

func cryptoLibraryAssessment(catalog *cryptolibrary.Catalog, purl, version string) cryptolibrary.Assessment {
	if assessment, ok := catalog.Match(purl, version); ok {
		return assessment
	}
	return cryptolibrary.Assessment{PQCCapability: "unknown", Reason: "PURL did not match a catalogue entry after parsing"}
}

func cryptoLibraryFrom(catalog *cryptolibrary.Catalog, filters CryptoLibraryFilters) (string, []any) {
	documents := `(
		SELECT s.sbom_id, s.source_file, s.document_version, s.cluster, s.namespace, s.tags,
		       ` + projectKeyExpr + ` AS project_name
		FROM (SELECT * FROM sboms FINAL) AS s
	)`
	from := ` FROM ` + documents + ` AS d
		INNER JOIN (SELECT sbom_id, package_names, package_versions, package_purls FROM sbom_packages FINAL) AS p
		ON p.sbom_id = d.sbom_id
		ARRAY JOIN arrayMap(i -> (i, p.package_names[i], p.package_versions[i], p.package_purls[i]),
			arrayFilter((i, url) -> has(?, lowerUTF8(decodeURLComponent(replaceRegexpAll(url, '[@?#].*$', '')))),
				arrayEnumerate(p.package_purls), p.package_purls)) AS pkg
		WHERE (? = '' OR d.project_name = ?)
		AND (? = '' OR d.cluster = ?)
		AND (? = '' OR d.namespace = ?)
		AND (? = '' OR has(d.tags, ?))`
	args := []any{catalog.Keys(), filters.Project, filters.Project, filters.Cluster, filters.Cluster, filters.Namespace, filters.Namespace, filters.Tag, filters.Tag}
	if filters.Version != "" {
		from += ` AND d.document_version = ?`
		args = append(args, filters.Version)
	} else if !filters.Historical {
		from += ` AND (d.project_name, d.document_version) IN (
			SELECT s.project_name, argMax(s.document_version, ` + fmt.Sprintf(latestKey, "s") + `)
			FROM ` + projectSBOMs + ` AS s
			WHERE (? = '' OR s.cluster = ?) AND (? = '' OR s.namespace = ?) AND (? = '' OR has(s.tags, ?))
			GROUP BY s.project_name)`
		args = append(args, filters.Cluster, filters.Cluster, filters.Namespace, filters.Namespace, filters.Tag, filters.Tag)
	}
	return from, args
}

// QueryCryptoLibraries returns individual SBOM package declarations. Catalogue
// capability is not evidence that the package is invoked or configured.
func (c *Client) QueryCryptoLibraries(ctx context.Context, catalog *cryptolibrary.Catalog, filters CryptoLibraryFilters, page, pageSize uint64) (*CryptoLibraries, error) {
	result := &CryptoLibraries{Data: []CryptoLibraryItem{}, Page: page, PageSize: pageSize}
	if len(catalog.Keys()) == 0 {
		return result, nil
	}
	from, args := cryptoLibraryFrom(catalog, filters)
	if err := c.Conn.QueryRow(ctx, `SELECT count()`+from, args...).Scan(&result.Total); err != nil {
		return nil, fmt.Errorf("count crypto libraries: %w", err)
	}
	if page == 0 || pageSize == 0 || page-1 > ^uint64(0)/pageSize {
		return result, nil
	}
	rows, err := c.Conn.Query(ctx, `SELECT d.project_name, d.document_version, toString(d.sbom_id),
		d.source_file, d.cluster, d.namespace, pkg.2, pkg.3, pkg.4,
		uniqExact(d.project_name) OVER (PARTITION BY
			`+cryptoLibraryIdentity+`, pkg.3)`+
		from+` ORDER BY d.project_name, d.document_version, d.sbom_id, pkg.1 LIMIT ? OFFSET ?`,
		append(args, pageSize, (page-1)*pageSize)...)
	if err != nil {
		return nil, fmt.Errorf("query crypto libraries: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var item CryptoLibraryItem
		if err := rows.Scan(&item.Project, &item.Version, &item.SBOMID, &item.SourceFile, &item.Cluster, &item.Namespace, &item.PackageName, &item.PackageVersion, &item.PURL, &item.ProjectCount); err != nil {
			return nil, fmt.Errorf("scan crypto library: %w", err)
		}
		item.Assessment = cryptoLibraryAssessment(catalog, item.PURL, item.PackageVersion)
		result.Data = append(result.Data, item)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read crypto libraries: %w", err)
	}
	if err := rows.Close(); err != nil {
		return nil, fmt.Errorf("close crypto library query: %w", err)
	}
	ids := make([]string, 0, len(result.Data))
	seen := make(map[string]bool)
	for i := range result.Data {
		if id := result.Data[i].SBOMID; !seen[id] {
			seen[id] = true
			ids = append(ids, id)
		}
	}
	counts, err := c.cryptoLibraryVulnerabilityCounts(ctx, ids)
	if err != nil {
		return nil, err
	}
	for i := range result.Data {
		item := &result.Data[i]
		item.OpenVulnerabilities = counts[item.SBOMID][item.PURL]
	}
	return result, nil
}

// cryptoLibraryVulnerabilityCounts mirrors QuerySBOMVulnerabilities' scoped,
// alias-aware VEX selection and per-(SBOM, vulnerability, PURL) deduplication.
func (c *Client) cryptoLibraryVulnerabilityCounts(ctx context.Context, ids []string) (map[string]map[string]uint64, error) {
	counts := make(map[string]map[string]uint64)
	if len(ids) == 0 {
		return counts, nil
	}
	rows, err := c.Conn.Query(ctx, `
		SELECT toString(v.sbom_id), v.purl, count()
		FROM (
			SELECT sbom_id, vuln_id, purl FROM vulnerabilities FINAL
			WHERE has(?, toString(sbom_id))
			ORDER BY severity ASC, discovered_at DESC
			LIMIT 1 BY sbom_id, vuln_id, purl
		) AS v
		LEFT JOIN (
			SELECT f.sbom_id AS sbom_id, f.vuln_id AS vuln_id, f.purl AS purl,
				argMax(s.status, s.vex_timestamp) AS vex_status
			FROM (
				SELECT DISTINCT sbom_id, vuln_id, purl, arrayJoin(arrayConcat([vuln_id], aliases)) AS match_id
				FROM vulnerabilities FINAL WHERE has(?, toString(sbom_id))
			) AS f
			INNER JOIN (SELECT * FROM vex_statements FINAL WHERE has(?, sbom_id)) AS s
				ON s.vuln_id = f.match_id AND s.sbom_id = toString(f.sbom_id)
			WHERE s.product_purl = f.purl OR s.product_purl = '*'
			GROUP BY f.sbom_id, f.vuln_id, f.purl
		) AS vx ON vx.sbom_id = v.sbom_id AND vx.vuln_id = v.vuln_id AND vx.purl = v.purl
		WHERE ifNull(vx.vex_status, '') != 'not_affected'
		GROUP BY v.sbom_id, v.purl`, ids, ids, ids)
	if err != nil {
		return nil, fmt.Errorf("query crypto library vulnerabilities: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var id, purl string
		var count uint64
		if err := rows.Scan(&id, &purl, &count); err != nil {
			return nil, fmt.Errorf("scan crypto library vulnerabilities: %w", err)
		}
		if counts[id] == nil {
			counts[id] = make(map[string]uint64)
		}
		counts[id][purl] = count
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read crypto library vulnerabilities: %w", err)
	}
	return counts, nil
}
