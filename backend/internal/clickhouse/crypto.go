package clickhouse

import (
	"context"
	"fmt"
	"time"

	json "github.com/goccy/go-json"
	"github.com/google/uuid"
	"github.com/seebom-labs/bomhort/backend/internal/cbom"
	"github.com/seebom-labs/bomhort/backend/pkg/dto"
)

// InsertCrypto stores a document's sanitized assets before its SBOM commit marker.
func (c *Client) InsertCrypto(ctx context.Context, id uuid.UUID, at time.Time, cluster, namespace, project string, assets []cbom.Asset, evidence ...cbom.Evidence) error {
	generation := uuid.New()
	var evidenceJSON string
	if len(evidence) > 0 {
		raw, err := json.Marshal(evidence[0])
		if err != nil {
			return fmt.Errorf("encode crypto evidence: %w", err)
		}
		evidenceJSON = string(raw)
	}
	if len(assets) > 0 {
		batch, err := c.Conn.PrepareBatch(ctx, `INSERT INTO crypto_assets
			(ingested_at, sbom_id, generation, asset_index, cluster, namespace, project, name, asset_type, bom_ref, asset_json)`)
		if err != nil {
			return fmt.Errorf("prepare crypto assets: %w", err)
		}
		for i, asset := range assets {
			raw, err := json.Marshal(asset)
			if err != nil {
				return fmt.Errorf("encode crypto asset %d: %w", i, err)
			}
			if err := batch.Append(at, id, generation, uint32(i), cluster, namespace, project, asset.Name, asset.Properties.AssetType, asset.Ref, string(raw)); err != nil {
				return fmt.Errorf("append crypto asset %d: %w", i, err)
			}
		}
		if err := batch.Send(); err != nil {
			return fmt.Errorf("insert crypto assets: %w", err)
		}
	}

	batch, err := c.Conn.PrepareBatch(ctx, `INSERT INTO crypto_documents
		(ingested_at, sbom_id, generation, cluster, namespace, project, evidence_json)`)
	if err != nil {
		return fmt.Errorf("prepare crypto document: %w", err)
	}
	if err := batch.Append(at, id, generation, cluster, namespace, project, evidenceJSON); err != nil {
		return fmt.Errorf("append crypto document: %w", err)
	}
	if err := batch.Send(); err != nil {
		return fmt.Errorf("insert crypto document: %w", err)
	}
	return nil
}

type CryptoAsset struct {
	cbom.Asset
	QuantumClass cbom.QuantumClass `json:"quantum_class"`
}

type CryptoDocument struct {
	cbom.Evidence
	Inspected bool          `json:"inspected"`
	Data      []CryptoAsset `json:"data"`
	Total     uint64        `json:"total"`
	Page      uint64        `json:"page"`
	PageSize  uint64        `json:"page_size"`
}

// UUID breaks same-millisecond timestamp ties deterministically across readers.
const cryptoDocumentsLatest = `(SELECT sbom_id, argMax(generation, (ingested_at, generation)) AS generation,
	toUInt8(1) AS inspected FROM crypto_documents GROUP BY sbom_id)`

const cryptoAssetsLatest = `(SELECT * FROM crypto_assets
	WHERE (sbom_id, generation) IN (SELECT sbom_id, generation FROM ` + cryptoDocumentsLatest + `))`

func (c *Client) addCryptoListCounts(ctx context.Context, items []dto.SBOMListItem) error {
	if len(items) == 0 {
		return nil
	}
	ids := make([]uuid.UUID, len(items))
	indices := make(map[string]int, len(items))
	for i := range items {
		id, err := uuid.Parse(items[i].SBOMID)
		if err != nil {
			return fmt.Errorf("invalid SBOM ID in list: %w", err)
		}
		ids[i] = id
		indices[items[i].SBOMID] = i
	}
	rows, err := c.Conn.Query(ctx, `
		SELECT toString(d.sbom_id), ifNull(a.asset_count, 0)
		FROM (
			SELECT sbom_id, argMax(generation, (ingested_at, generation)) AS generation
			FROM crypto_documents WHERE sbom_id IN (?) GROUP BY sbom_id
		) AS d
		LEFT JOIN (
			SELECT sbom_id, generation, count() AS asset_count
			FROM crypto_assets WHERE sbom_id IN (?) GROUP BY sbom_id, generation
		) AS a ON a.sbom_id = d.sbom_id AND a.generation = d.generation`, ids, ids)
	if err != nil {
		return fmt.Errorf("query SBOM crypto counts: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		var count uint64
		if err := rows.Scan(&id, &count); err != nil {
			return fmt.Errorf("scan SBOM crypto counts: %w", err)
		}
		if i, ok := indices[id]; ok {
			items[i].CryptoInspected = true
			items[i].CryptoAssetCount = count
		}
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("read SBOM crypto counts: %w", err)
	}
	return nil
}

// QueryCryptoDocument distinguishes a previously uninspected document from
// an inspected document that did not declare any crypto assets.
func (c *Client) QueryCryptoDocument(ctx context.Context, sbomID string, page, pageSize uint64) (*CryptoDocument, error) {
	exists, err := c.SBOMExists(ctx, sbomID)
	if err != nil {
		return nil, err
	}
	if !exists {
		return nil, ErrSBOMNotFound
	}
	result := &CryptoDocument{Data: []CryptoAsset{}, Page: page, PageSize: pageSize, Evidence: cbom.Evidence{Endpoints: []cbom.Endpoint{}}}
	var generation uuid.UUID
	var inspected uint64
	if err := c.Conn.QueryRow(ctx, "SELECT count(), any(generation) FROM "+cryptoDocumentsLatest+" WHERE sbom_id = ?", sbomID).Scan(&inspected, &generation); err != nil {
		return nil, fmt.Errorf("check crypto document: %w", err)
	}
	result.Inspected = inspected > 0
	if !result.Inspected {
		return result, nil
	}
	var evidenceJSON string
	if err := c.Conn.QueryRow(ctx, "SELECT evidence_json FROM crypto_documents WHERE sbom_id = ? AND generation = ? LIMIT 1", sbomID, generation).Scan(&evidenceJSON); err != nil {
		return nil, fmt.Errorf("query crypto evidence: %w", err)
	}
	if evidenceJSON != "" {
		if err := json.Unmarshal([]byte(evidenceJSON), &result.Evidence); err != nil {
			return nil, fmt.Errorf("decode stored crypto evidence: %w", err)
		}
		if result.Endpoints == nil {
			result.Endpoints = []cbom.Endpoint{}
		}
		if result.Source != nil && result.Source.Tools == nil {
			result.Source.Tools = []string{}
		}
		for i := range result.Endpoints {
			endpoint := &result.Endpoints[i]
			endpoint.ClassifyProbes()
			if endpoint.TLS13AcceptedGroups == nil {
				endpoint.TLS13AcceptedGroups = []string{}
			}
			if endpoint.TLS12AcceptedGroups == nil {
				endpoint.TLS12AcceptedGroups = []string{}
			}
			if endpoint.AmbiguousProperties == nil {
				endpoint.AmbiguousProperties = []string{}
			}
			if endpoint.DependencyRefs == nil {
				endpoint.DependencyRefs = []string{}
			}
		}
	}
	if err := c.Conn.QueryRow(ctx, "SELECT count() FROM crypto_assets WHERE sbom_id = ? AND generation = ?", sbomID, generation).Scan(&result.Total); err != nil {
		return nil, fmt.Errorf("count crypto assets: %w", err)
	}
	if page == 0 || pageSize == 0 || (page-1) > ^uint64(0)/pageSize {
		return result, nil
	}
	rows, err := c.Conn.Query(ctx, `SELECT asset_json FROM crypto_assets
		WHERE sbom_id = ? AND generation = ? ORDER BY asset_index LIMIT ? OFFSET ?`, sbomID, generation, pageSize, (page-1)*pageSize)
	if err != nil {
		return nil, fmt.Errorf("query crypto assets: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return nil, fmt.Errorf("scan crypto asset: %w", err)
		}
		var asset cbom.Asset
		if err := json.Unmarshal([]byte(raw), &asset); err != nil {
			return nil, fmt.Errorf("decode stored crypto asset: %w", err)
		}
		result.Data = append(result.Data, CryptoAsset{Asset: asset, QuantumClass: cbom.Classify(asset)})
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read crypto assets: %w", err)
	}
	return result, nil
}
