package clickhouse

import (
	"context"
	"fmt"
)

type CryptoCoverage struct {
	Documents     uint64 `json:"documents"`
	Inspected     uint64 `json:"inspected"`
	WithAssets    uint64 `json:"with_assets"`
	WithoutAssets uint64 `json:"without_assets"`
	Uninspected   uint64 `json:"uninspected"`
}

// QueryCryptoCoverage counts documents, not projects or deployments.
func (c *Client) QueryCryptoCoverage(ctx context.Context, historical bool) (*CryptoCoverage, error) {
	return c.QueryCryptoCoverageFiltered(ctx, CryptoInventoryFilters{Historical: historical})
}

func (c *Client) QueryCryptoCoverageFiltered(ctx context.Context, filters CryptoInventoryFilters) (*CryptoCoverage, error) {
	filter := `WHERE (? = '' OR s.project_name = ?) AND (? = '' OR s.cluster = ?)
		AND (? = '' OR s.namespace = ?) AND (? = '' OR has(s.tags, ?))`
	args := []any{filters.Project, filters.Project, filters.Cluster, filters.Cluster, filters.Namespace, filters.Namespace, filters.Tag, filters.Tag}
	if filters.Version != "" {
		filter += ` AND s.document_version = ?`
		args = append(args, filters.Version)
	} else if !filters.Historical {
		filter += ` AND (s.project_name, s.document_version) IN (
			SELECT p.project_name, argMax(p.document_version, ` + fmt.Sprintf(latestKey, "p") + `)
			FROM ` + projectSBOMs + ` AS p
			WHERE (? = '' OR p.cluster = ?) AND (? = '' OR p.namespace = ?) AND (? = '' OR has(p.tags, ?))
			GROUP BY p.project_name)`
		args = append(args, filters.Cluster, filters.Cluster, filters.Namespace, filters.Namespace, filters.Tag, filters.Tag)
	}
	var result CryptoCoverage
	err := c.Conn.QueryRow(ctx, `
		SELECT count(), countIf(cd.inspected = 1),
		       countIf(cd.inspected = 1 AND a.asset_count > 0),
		       countIf(cd.inspected = 1 AND a.asset_count = 0),
		       countIf(cd.inspected = 0)
		FROM `+projectSBOMs+` AS s
		LEFT JOIN `+cryptoDocumentsLatest+` AS cd
		  ON s.sbom_id = cd.sbom_id
		LEFT JOIN (SELECT sbom_id, generation, count() AS asset_count FROM crypto_assets GROUP BY sbom_id, generation) AS a
		  ON cd.sbom_id = a.sbom_id AND cd.generation = a.generation
		`+filter, args...).Scan(&result.Documents, &result.Inspected, &result.WithAssets, &result.WithoutAssets, &result.Uninspected)
	if err != nil {
		return nil, fmt.Errorf("query crypto coverage: %w", err)
	}
	return &result, nil
}
