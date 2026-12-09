package clickhouse

import (
	"context"
	"fmt"

	"github.com/seebom-labs/bomhort/backend/internal/cbom"
)

type CryptoHistoryRow struct {
	Version           string `json:"version"`
	Cluster           string `json:"cluster"`
	Namespace         string `json:"namespace"`
	Documents         uint64 `json:"documents"`
	Inspected         uint64 `json:"inspected"`
	WithAssets        uint64 `json:"with_assets"`
	Assets            uint64 `json:"assets"`
	QuantumVulnerable uint64 `json:"quantum_vulnerable"`
	QuantumReduced    uint64 `json:"quantum_reduced"`
	PQC               uint64 `json:"pqc"`
	Hybrid            uint64 `json:"hybrid"`
	Unknown           uint64 `json:"unknown"`
}

type CryptoHistory struct {
	Data     []CryptoHistoryRow `json:"data"`
	Total    uint64             `json:"total"`
	Page     uint64             `json:"page"`
	PageSize uint64             `json:"page_size"`
}

// QueryCryptoHistory groups declarations by version and ownership, not deployment.
func (c *Client) QueryCryptoHistory(ctx context.Context, project string, page, size uint64) (*CryptoHistory, error) {
	result := &CryptoHistory{Data: []CryptoHistoryRow{}, Page: page, PageSize: size}
	if err := c.Conn.QueryRow(ctx, `SELECT count() FROM (SELECT document_version, cluster, namespace FROM `+
		projectSBOMs+` WHERE project_name = ? GROUP BY document_version, cluster, namespace)`, project).Scan(&result.Total); err != nil {
		return nil, fmt.Errorf("count crypto history: %w", err)
	}
	if page == 0 || size == 0 || page-1 > ^uint64(0)/size {
		return result, nil
	}
	name := `upperUTF8(replaceRegexpAll(a.name, '[-_ ]', ''))`
	curve := `upperUTF8(replaceRegexpAll(JSONExtractString(a.asset_json, 'properties', 'algorithmProperties', 'curve'), '[-_ ]', ''))`
	elliptic := `upperUTF8(replaceRegexpAll(replaceRegexpAll(JSONExtractString(a.asset_json, 'properties', 'algorithmProperties', 'ellipticCurve'), '^.*/', ''), '[-_ ]', ''))`
	query := `SELECT s.document_version, s.cluster, s.namespace, count(),
		countIf(cd.inspected = 1), countIf(cd.inspected = 1 AND a.asset_count > 0),
		sum(a.asset_count), sum(a.vulnerable), sum(a.reduced), sum(a.pqc), sum(a.hybrid)
		FROM ` + projectSBOMs + ` AS s
		LEFT JOIN ` + cryptoDocumentsLatest + ` AS cd ON s.sbom_id = cd.sbom_id
		LEFT JOIN (
			SELECT a.sbom_id, a.generation, count() AS asset_count,
				countIf(a.asset_type = 'algorithm' AND ` + cryptoVulnerablePredicate(name, curve, elliptic) + `) AS vulnerable,
				countIf(a.asset_type = 'algorithm' AND has(?, ` + name + `)) AS reduced,
				countIf(a.asset_type = 'algorithm' AND has(?, ` + name + `)) AS pqc,
				countIf(a.asset_type = 'algorithm' AND has(?, ` + name + `)) AS hybrid
			FROM crypto_assets AS a
			WHERE a.sbom_id IN (SELECT sbom_id FROM ` + projectSBOMs + ` WHERE project_name = ?)
			GROUP BY a.sbom_id, a.generation
		) AS a ON cd.sbom_id = a.sbom_id AND cd.generation = a.generation
		WHERE s.project_name = ?
		GROUP BY s.document_version, s.cluster, s.namespace
		ORDER BY max(s.ingested_at) DESC, s.document_version, s.cluster, s.namespace LIMIT ? OFFSET ?`
	rows, err := c.Conn.Query(ctx, query, cbom.KnownNames(cbom.QuantumVulnerable),
		cbom.KnownNames(cbom.Unknown), cbom.KnownNames(cbom.Unknown), cbom.HybridNameMarkers(),
		cbom.VulnerableCurves(), cbom.VulnerableCurves(),
		cbom.KnownNames(cbom.QuantumReduced), cbom.KnownNames(cbom.PostQuantum), cbom.KnownNames(cbom.Hybrid), project, project, size, (page-1)*size)
	if err != nil {
		return nil, fmt.Errorf("query crypto history: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var row CryptoHistoryRow
		if err := rows.Scan(&row.Version, &row.Cluster, &row.Namespace, &row.Documents, &row.Inspected, &row.WithAssets,
			&row.Assets, &row.QuantumVulnerable, &row.QuantumReduced, &row.PQC, &row.Hybrid); err != nil {
			return nil, fmt.Errorf("scan crypto history: %w", err)
		}
		row.Unknown = row.Assets - row.QuantumVulnerable - row.QuantumReduced - row.PQC - row.Hybrid
		result.Data = append(result.Data, row)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read crypto history: %w", err)
	}
	return result, nil
}
