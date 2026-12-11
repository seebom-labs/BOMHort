package main

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/seebom-labs/bomhort/backend/internal/clickhouse"
)

type fakeCryptoSummaryReader struct {
	filters clickhouse.CryptoInventoryFilters
	err     error
}

func (f *fakeCryptoSummaryReader) QueryCryptoSummary(_ context.Context, filters clickhouse.CryptoInventoryFilters) (*clickhouse.CryptoSummary, error) {
	f.filters = filters
	return &clickhouse.CryptoSummary{Total: 2, QuantumVulnerable: 1, Unknown: 1}, f.err
}

func TestCryptoSummaryHandler(t *testing.T) {
	reader := &fakeCryptoSummaryReader{}
	handler := cryptoSummaryHandler(reader)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/crypto/summary?project=p&version=2&cluster=c&namespace=n&tag=t", nil))
	if rec.Code != http.StatusOK || reader.filters.Project != "p" || reader.filters.Version != "2" || reader.filters.Cluster != "c" || reader.filters.Namespace != "n" || reader.filters.Tag != "t" {
		t.Fatalf("status %d filters %+v", rec.Code, reader.filters)
	}
	for _, query := range []string{"?class=pqc", "?historical=1"} {
		rec = httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/crypto/summary"+query, nil))
		if rec.Code != http.StatusBadRequest {
			t.Errorf("%s: status %d", query, rec.Code)
		}
	}
	reader.err = errors.New("db down")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/crypto/summary", nil))
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("database error: %d", rec.Code)
	}
}
