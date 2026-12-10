package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/seebom-labs/bomhort/backend/internal/clickhouse"
	"github.com/seebom-labs/bomhort/backend/internal/rulesource"
)

type policyFilterReader struct {
	filters clickhouse.CryptoInventoryFilters
}

func (f *policyFilterReader) QueryCryptoInventoryFiltered(_ context.Context, filters clickhouse.CryptoInventoryFilters, page, size uint64) (*clickhouse.CryptoInventory, error) {
	f.filters = filters
	return &clickhouse.CryptoInventory{Data: []clickhouse.CryptoInventoryItem{}, Page: page, PageSize: size}, nil
}

func TestCryptoPolicyAssetFilters(t *testing.T) {
	rules, err := watchCryptoPolicy(context.Background(), rulesource.Options{Paths: []string{filepath.Join(t.TempDir(), "missing")}}, 0)
	if err != nil {
		t.Fatal(err)
	}
	reader := &policyFilterReader{}
	rec := httptest.NewRecorder()
	cryptoPolicyHandler(reader, rules).ServeHTTP(rec, httptest.NewRequest(http.MethodGet,
		"/api/v1/crypto/policy?primitive=sign&parameter_set=768&protocol_version=1.3&cert_issuer=ca&suite_class=hybrid&sort=references", nil))
	if rec.Code != http.StatusOK || reader.filters.Primitive != "sign" || reader.filters.ParameterSet != "768" ||
		reader.filters.ProtocolVersion != "1.3" || reader.filters.CertIssuer != "ca" ||
		reader.filters.SuiteClass != "hybrid" || reader.filters.Sort != "references" {
		t.Fatalf("status %d filters %+v", rec.Code, reader.filters)
	}
}
