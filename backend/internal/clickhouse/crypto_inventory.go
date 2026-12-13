package clickhouse

import (
	"context"
	"fmt"
	"strings"

	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"
	json "github.com/goccy/go-json"
	"github.com/seebom-labs/bomhort/backend/internal/cbom"
)

type CryptoInventoryItem struct {
	Project    string `json:"project"`
	Version    string `json:"version"`
	SBOMID     string `json:"sbom_id"`
	SourceFile string `json:"source_file"`
	Cluster    string `json:"cluster"`
	Namespace  string `json:"namespace"`
	CryptoAsset
}

type CryptoInventory struct {
	Data     []CryptoInventoryItem `json:"data"`
	Total    uint64                `json:"total"`
	Page     uint64                `json:"page"`
	PageSize uint64                `json:"page_size"`
}

type CryptoInventoryFilters struct {
	Project, Version, Class, Cluster, Namespace, Tag, Search         string
	Primitive, ParameterSet, ProtocolVersion, CertIssuer, SuiteClass string
	Sort                                                             string
	Historical                                                       bool
}

func cryptoInventoryFrom(filters CryptoInventoryFilters) (string, []any, error) {
	documents := `(
		SELECT s.sbom_id, s.source_file, s.document_version, s.cluster, s.namespace, s.tags,
		       ` + projectKeyExpr + ` AS project_name
		FROM (SELECT * FROM sboms FINAL) AS s
	)`
	scope, scopeArgs := cryptoInventoryDocumentScope(filters)
	from := ` FROM ` + documents + ` AS d
		INNER JOIN (
			SELECT * FROM crypto_assets
			WHERE (sbom_id, generation) IN (
				SELECT sbom_id, argMax(generation, (ingested_at, generation))
				FROM crypto_documents
				WHERE sbom_id IN (SELECT s.sbom_id FROM ` + projectSBOMs + ` AS s WHERE ` + scope + `)
				GROUP BY sbom_id
			)
		) AS a ON a.sbom_id = d.sbom_id
		WHERE (? = '' OR d.project_name = ?)
		AND (? = '' OR d.cluster = ?)
		AND (? = '' OR d.namespace = ?)
		AND (? = '' OR has(d.tags, ?))`
	args := append(scopeArgs, filters.Project, filters.Project, filters.Cluster, filters.Cluster, filters.Namespace, filters.Namespace, filters.Tag, filters.Tag)
	if filters.Search != "" {
		from += ` AND positionCaseInsensitiveUTF8(a.name, ?) > 0`
		args = append(args, filters.Search)
	}
	for _, filter := range []struct{ path, value string }{
		{"'algorithmProperties', 'primitive'", filters.Primitive},
		{"'algorithmProperties', 'parameterSetIdentifier'", filters.ParameterSet},
		{"'protocolProperties', 'version'", filters.ProtocolVersion},
		{"'certificateProperties', 'issuerName'", filters.CertIssuer},
	} {
		if filter.value != "" {
			from += ` AND positionCaseInsensitiveUTF8(JSONExtractString(a.asset_json, 'properties', ` + filter.path + `), ?) > 0`
			args = append(args, filter.value)
		}
	}
	if filters.SuiteClass != "" {
		switch filters.SuiteClass {
		case "quantum_vulnerable", "quantum_reduced", "pqc", "hybrid":
			from += ` AND arrayExists(s -> has(JSONExtract(s, 'classes', 'Array(String)'), ?), JSONExtractArrayRaw(a.asset_json, 'suite_indicators'))`
			args = append(args, filters.SuiteClass)
		case "unresolved":
			from += ` AND arrayExists(s -> JSONExtractInt(s, 'unresolved_refs') > 0 OR empty(JSONExtract(s, 'classes', 'Array(String)')), JSONExtractArrayRaw(a.asset_json, 'suite_indicators'))`
		default:
			return "", nil, fmt.Errorf("invalid suite class %q", filters.SuiteClass)
		}
	}
	if filters.Class != "" {
		kind := cbom.QuantumClass(filters.Class)
		if kind != cbom.QuantumVulnerable && kind != cbom.QuantumReduced && kind != cbom.PostQuantum && kind != cbom.Hybrid && kind != cbom.Unknown {
			return "", nil, fmt.Errorf("invalid crypto class %q", filters.Class)
		}
		name := `upperUTF8(replaceRegexpAll(a.name, '[-_ ]', ''))`
		curve := `upperUTF8(replaceRegexpAll(JSONExtractString(a.asset_json, 'properties', 'algorithmProperties', 'curve'), '[-_ ]', ''))`
		ellipticCurve := `upperUTF8(replaceRegexpAll(replaceRegexpAll(JSONExtractString(a.asset_json, 'properties', 'algorithmProperties', 'ellipticCurve'), '^.*/', ''), '[-_ ]', ''))`
		switch kind {
		case cbom.Unknown:
			from += ` AND NOT (a.asset_type = 'algorithm' AND (has(?, ` + name + `) OR ((has(?, ` + curve + `) OR has(?, ` + ellipticCurve + `)) AND NOT ` + cryptoHybridNamePredicate(name) + `)))`
			args = append(args, cbom.KnownNames(cbom.Unknown), cbom.VulnerableCurves(), cbom.VulnerableCurves(), cbom.HybridNameMarkers())
		case cbom.QuantumVulnerable:
			from += ` AND a.asset_type = 'algorithm' AND ` + cryptoVulnerablePredicate(name, curve, ellipticCurve)
			args = append(args, cbom.KnownNames(kind), cbom.KnownNames(cbom.Unknown), cbom.KnownNames(cbom.Unknown),
				cbom.HybridNameMarkers(), cbom.VulnerableCurves(), cbom.VulnerableCurves())
		default:
			from += ` AND a.asset_type = 'algorithm' AND has(?, ` + name + `)`
			args = append(args, cbom.KnownNames(kind))
		}
	}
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
	return from, args, nil
}

func cryptoInventoryDocumentScope(filters CryptoInventoryFilters) (string, []any) {
	ownerFilter := `(? = '' OR s.project_name = ?)
		AND (? = '' OR s.cluster = ?)
		AND (? = '' OR s.namespace = ?)
		AND (? = '' OR has(s.tags, ?))`
	args := []any{filters.Project, filters.Project, filters.Cluster, filters.Cluster, filters.Namespace, filters.Namespace, filters.Tag, filters.Tag}
	where := ownerFilter
	if filters.Version != "" {
		where += ` AND s.document_version = ?`
		args = append(args, filters.Version)
	} else if !filters.Historical {
		where += ` AND (s.project_name, s.document_version) IN (
			SELECT s.project_name, argMax(s.document_version, ` + fmt.Sprintf(latestKey, "s") + `)
			FROM ` + projectSBOMs + ` AS s
			WHERE (? = '' OR s.cluster = ?) AND (? = '' OR s.namespace = ?) AND (? = '' OR has(s.tags, ?))
			GROUP BY s.project_name)`
		args = append(args, filters.Cluster, filters.Cluster, filters.Namespace, filters.Namespace, filters.Tag, filters.Tag)
	}
	return strings.TrimSpace(where), args
}

func cryptoVulnerablePredicate(name, curve, ellipticCurve string) string {
	return `(has(?, ` + name + `) OR (NOT has(?, ` + name + `) AND NOT has(?, ` + name + `) AND NOT ` +
		cryptoHybridNamePredicate(name) + ` AND (has(?, ` + curve + `) OR has(?, ` + ellipticCurve + `))))`
}

func cryptoHybridNamePredicate(name string) string {
	return `arrayExists(marker -> position(` + name + `, marker) > 0, ?)`
}

const cryptoInventorySelect = `SELECT d.project_name, d.document_version, toString(d.sbom_id),
	d.source_file, d.cluster, d.namespace, a.asset_json`
const cryptoInventoryOrder = ` ORDER BY d.project_name, d.document_version, d.sbom_id, a.asset_index`

func cryptoOrder(filters CryptoInventoryFilters) string {
	if filters.Sort == "references" {
		return ` ORDER BY length(JSONExtractArrayRaw(a.asset_json, 'used_by_refs')) DESC, d.project_name, d.document_version, d.sbom_id, a.asset_index`
	}
	return cryptoInventoryOrder
}

func scanCryptoInventory(rows driver.Rows) (CryptoInventoryItem, error) {
	var item CryptoInventoryItem
	var raw string
	if err := rows.Scan(&item.Project, &item.Version, &item.SBOMID, &item.SourceFile, &item.Cluster, &item.Namespace, &raw); err != nil {
		return item, fmt.Errorf("scan crypto inventory: %w", err)
	}
	var asset cbom.Asset
	if err := json.Unmarshal([]byte(raw), &asset); err != nil {
		return item, fmt.Errorf("decode crypto inventory: %w", err)
	}
	item.CryptoAsset = CryptoAsset{Asset: asset, QuantumClass: cbom.Classify(asset)}
	return item, nil
}

// QueryCryptoInventory returns declared assets individually, never asserting
// that separate documents describe the same artifact or runtime deployment.
func (c *Client) QueryCryptoInventory(ctx context.Context, project, class string, historical bool, page, pageSize uint64) (*CryptoInventory, error) {
	return c.QueryCryptoInventoryFiltered(ctx, CryptoInventoryFilters{Project: project, Class: class, Historical: historical}, page, pageSize)
}

func (c *Client) QueryCryptoInventoryFiltered(ctx context.Context, filters CryptoInventoryFilters, page, pageSize uint64) (*CryptoInventory, error) {
	from, args, err := cryptoInventoryFrom(filters)
	if err != nil {
		return nil, err
	}
	result := &CryptoInventory{Data: []CryptoInventoryItem{}, Page: page, PageSize: pageSize}
	if err := c.Conn.QueryRow(ctx, `SELECT count()`+from, args...).Scan(&result.Total); err != nil {
		return nil, fmt.Errorf("count crypto inventory: %w", err)
	}
	if page == 0 || pageSize == 0 || page-1 > ^uint64(0)/pageSize {
		return result, nil
	}
	rows, err := c.Conn.Query(ctx, cryptoInventorySelect+from+cryptoOrder(filters)+` LIMIT ? OFFSET ?`,
		append(args, pageSize, (page-1)*pageSize)...)
	if err != nil {
		return nil, fmt.Errorf("query crypto inventory: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		item, err := scanCryptoInventory(rows)
		if err != nil {
			return nil, err
		}
		result.Data = append(result.Data, item)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read crypto inventory: %w", err)
	}
	return result, nil
}

type CryptoInventoryCursor struct {
	rows driver.Rows
	item CryptoInventoryItem
	err  error
}

func (c *Client) StreamCryptoInventory(ctx context.Context, project, class string, historical bool) (*CryptoInventoryCursor, error) {
	return c.StreamCryptoInventoryFiltered(ctx, CryptoInventoryFilters{Project: project, Class: class, Historical: historical})
}

func (c *Client) StreamCryptoInventoryFiltered(ctx context.Context, filters CryptoInventoryFilters) (*CryptoInventoryCursor, error) {
	from, args, err := cryptoInventoryFrom(filters)
	if err != nil {
		return nil, err
	}
	rows, err := c.Conn.Query(ctx, cryptoInventorySelect+from+cryptoOrder(filters), args...)
	if err != nil {
		return nil, fmt.Errorf("query crypto inventory stream: %w", err)
	}
	return &CryptoInventoryCursor{rows: rows}, nil
}

func (c *CryptoInventoryCursor) Next() bool {
	if c.err != nil || !c.rows.Next() {
		return false
	}
	c.item, c.err = scanCryptoInventory(c.rows)
	return c.err == nil
}

func (c *CryptoInventoryCursor) Item() CryptoInventoryItem { return c.item }
func (c *CryptoInventoryCursor) Err() error {
	if c.err != nil {
		return c.err
	}
	return c.rows.Err()
}
func (c *CryptoInventoryCursor) Close() error { return c.rows.Close() }
