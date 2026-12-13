package clickhouse

import (
	"context"
	"fmt"
)

type CryptoProjectDocument struct {
	SBOMID     string `json:"sbom_id"`
	SourceFile string `json:"source_file"`
	Version    string `json:"version"`
	Cluster    string `json:"cluster"`
	Namespace  string `json:"namespace"`
	Inspected  bool   `json:"inspected"`
	AssetCount uint64 `json:"asset_count"`
}

type CryptoProject struct {
	Project  string                  `json:"project"`
	Version  string                  `json:"version"`
	Data     []CryptoProjectDocument `json:"data"`
	Total    uint64                  `json:"total"`
	Page     uint64                  `json:"page"`
	PageSize uint64                  `json:"page_size"`
}

// QueryProjectCrypto keeps each document and ownership scope separate; a
// matching project/version does not establish that two artifacts are identical.
func (c *Client) QueryProjectCrypto(ctx context.Context, project, version string, page, pageSize uint64) (*CryptoProject, error) {
	var projectCount uint64
	var latest string
	if err := c.Conn.QueryRow(ctx, fmt.Sprintf(`
		SELECT count(), argMax(document_version, %s)
		FROM %s AS s WHERE s.project_name = ?`, fmt.Sprintf(latestKey, "s"), projectSBOMs),
		project).Scan(&projectCount, &latest); err != nil {
		return nil, fmt.Errorf("find crypto project: %w", err)
	}
	if projectCount == 0 {
		return nil, ErrSBOMNotFound
	}
	if version == "" {
		version = latest
	}
	result := &CryptoProject{Project: project, Version: version, Data: []CryptoProjectDocument{}, Page: page, PageSize: pageSize}
	const documents = `(
		SELECT s.sbom_id, s.source_file, s.document_version, s.cluster, s.namespace,
		       ` + projectKeyExpr + ` AS project_name
		FROM (SELECT * FROM sboms FINAL) AS s
	)`
	if err := c.Conn.QueryRow(ctx, `SELECT count() FROM `+documents+` AS d WHERE d.project_name = ? AND d.document_version = ?`, project, version).Scan(&result.Total); err != nil {
		return nil, fmt.Errorf("count crypto project documents: %w", err)
	}
	if page == 0 || pageSize == 0 || page-1 > ^uint64(0)/pageSize {
		return result, nil
	}
	rows, err := c.Conn.Query(ctx, `
		SELECT toString(d.sbom_id), d.source_file, d.document_version, d.cluster, d.namespace,
		       ifNull(cd.inspected, 0), ifNull(a.asset_count, 0)
		FROM `+documents+` AS d
		LEFT JOIN (SELECT sbom_id, generation, inspected FROM `+cryptoDocumentsLatest+`
		  WHERE sbom_id IN (SELECT sbom_id FROM `+documents+` AS p WHERE p.project_name = ? AND p.document_version = ?)) AS cd
		  ON d.sbom_id = cd.sbom_id
		LEFT JOIN (SELECT sbom_id, generation, count() AS asset_count FROM crypto_assets
		  WHERE sbom_id IN (SELECT sbom_id FROM `+documents+` AS p WHERE p.project_name = ? AND p.document_version = ?)
		  GROUP BY sbom_id, generation) AS a
		  ON cd.sbom_id = a.sbom_id AND cd.generation = a.generation
		WHERE d.project_name = ? AND d.document_version = ?
		ORDER BY d.source_file, d.sbom_id LIMIT ? OFFSET ?`, project, version, project, version, project, version, pageSize, (page-1)*pageSize)
	if err != nil {
		return nil, fmt.Errorf("query crypto project documents: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var doc CryptoProjectDocument
		var inspected uint8
		if err := rows.Scan(&doc.SBOMID, &doc.SourceFile, &doc.Version, &doc.Cluster, &doc.Namespace, &inspected, &doc.AssetCount); err != nil {
			return nil, fmt.Errorf("scan crypto project document: %w", err)
		}
		doc.Inspected = inspected != 0
		result.Data = append(result.Data, doc)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read crypto project documents: %w", err)
	}
	return result, nil
}
