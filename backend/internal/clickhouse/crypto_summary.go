package clickhouse

import (
	"context"
	"fmt"

	"github.com/seebom-labs/bomhort/backend/internal/cbom"
)

type CryptoSummary struct {
	Total             uint64                 `json:"total"`
	QuantumVulnerable uint64                 `json:"quantum_vulnerable"`
	QuantumReduced    uint64                 `json:"quantum_reduced"`
	PostQuantum       uint64                 `json:"pqc"`
	Hybrid            uint64                 `json:"hybrid"`
	Unknown           uint64                 `json:"unknown"`
	Primitives        []CryptoPrimitiveCount `json:"primitives"`
}

type CryptoPrimitiveCount struct {
	Primitive string `json:"primitive"`
	Count     uint64 `json:"count"`
}

// QueryCryptoSummary counts declarations, not deployments or runtime use.
func (c *Client) QueryCryptoSummary(ctx context.Context, filters CryptoInventoryFilters) (*CryptoSummary, error) {
	from, args, err := cryptoInventoryFrom(filters)
	if err != nil {
		return nil, err
	}
	name := `upperUTF8(replaceRegexpAll(a.name, '[-_ ]', ''))`
	curve := `upperUTF8(replaceRegexpAll(JSONExtractString(a.asset_json, 'properties', 'algorithmProperties', 'curve'), '[-_ ]', ''))`
	ellipticCurve := `upperUTF8(replaceRegexpAll(replaceRegexpAll(JSONExtractString(a.asset_json, 'properties', 'algorithmProperties', 'ellipticCurve'), '^.*/', ''), '[-_ ]', ''))`
	selectSQL := `SELECT count(),
		countIf(a.asset_type = 'algorithm' AND ` + cryptoVulnerablePredicate(name, curve, ellipticCurve) + `),
		countIf(a.asset_type = 'algorithm' AND has(?, ` + name + `)),
		countIf(a.asset_type = 'algorithm' AND has(?, ` + name + `)),
		countIf(a.asset_type = 'algorithm' AND has(?, ` + name + `))`
	params := []any{cbom.KnownNames(cbom.QuantumVulnerable), cbom.KnownNames(cbom.Unknown), cbom.KnownNames(cbom.Unknown), cbom.VulnerableCurves(), cbom.VulnerableCurves(),
		cbom.KnownNames(cbom.QuantumReduced), cbom.KnownNames(cbom.PostQuantum), cbom.KnownNames(cbom.Hybrid)}
	params = append(params, args...)
	var result CryptoSummary
	if err := c.Conn.QueryRow(ctx, selectSQL+from, params...).Scan(&result.Total, &result.QuantumVulnerable, &result.QuantumReduced, &result.PostQuantum, &result.Hybrid); err != nil {
		return nil, fmt.Errorf("query crypto summary: %w", err)
	}
	result.Unknown = result.Total - result.QuantumVulnerable - result.QuantumReduced - result.PostQuantum - result.Hybrid
	primitive := `JSONExtractString(a.asset_json, 'properties', 'algorithmProperties', 'primitive')`
	rows, err := c.Conn.Query(ctx, `SELECT if(`+primitive+` = '', '(unspecified)', leftUTF8(`+primitive+`, 200)) AS primitive, count()`+
		from+` AND a.asset_type = 'algorithm' GROUP BY primitive ORDER BY count() DESC, primitive ASC LIMIT 10`, args...)
	if err != nil {
		return nil, fmt.Errorf("query crypto primitives: %w", err)
	}
	defer rows.Close()
	result.Primitives = []CryptoPrimitiveCount{}
	for rows.Next() {
		var item CryptoPrimitiveCount
		if err := rows.Scan(&item.Primitive, &item.Count); err != nil {
			return nil, fmt.Errorf("scan crypto primitive: %w", err)
		}
		result.Primitives = append(result.Primitives, item)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read crypto primitives: %w", err)
	}
	return &result, nil
}
