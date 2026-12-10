package main

import (
	"context"
	"encoding/csv"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/seebom-labs/bomhort/backend/internal/cbom"
	"github.com/seebom-labs/bomhort/backend/internal/clickhouse"
)

func TestCryptoMigrationReport(t *testing.T) {
	stream := func(_ context.Context, filters clickhouse.CryptoInventoryFilters) (cryptoInventoryRows, error) {
		if filters.Project != "p" || filters.Class != "quantum_vulnerable" || !filters.Historical || filters.Sort != "references" || filters.SuiteClass != "unresolved" {
			t.Errorf("filters: %+v", filters)
		}
		return &fakeCryptoRows{items: []clickhouse.CryptoInventoryItem{{
			Project: filters.Project,
			CryptoAsset: clickhouse.CryptoAsset{
				Asset: cbom.Asset{Name: "=RSA", UsedByRefs: []string{"a", "b"}, UsedByTruncated: true, Properties: cbom.CryptoProperties{Algorithm: &cbom.AlgorithmProperties{Primitive: "signature", ParameterSetIdentifier: "2048"}}}, QuantumClass: cbom.QuantumVulnerable,
			},
		}}}, nil
	}
	rec := httptest.NewRecorder()
	cryptoMigrationReportHandler(stream).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/reports/crypto-migration?project=p&class=quantum_vulnerable&historical=true&sort=references&suite_class=unresolved", nil))
	rows, err := csv.NewReader(strings.NewReader(rec.Body.String())).ReadAll()
	if err != nil || rec.Code != http.StatusOK || len(rows) != 2 || rows[1][7] != "'=RSA" || rows[1][10] != "assess quantum-vulnerable public-key dependency" || rows[1][11] != "signature" || rows[1][12] != "2048" || rows[1][13] != "2" || rows[0][14] != "used_by_truncated" || rows[1][14] != "true" {
		t.Fatalf("status %d rows %+v error %v", rec.Code, rows, err)
	}
}
