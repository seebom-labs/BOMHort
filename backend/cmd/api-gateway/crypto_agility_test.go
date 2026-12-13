package main

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/seebom-labs/bomhort/backend/internal/clickhouse"
)

type fakeCryptoAgilityReader struct {
	filters clickhouse.CryptoInventoryFilters
	err     error
}

func (f *fakeCryptoAgilityReader) QueryCryptoAgility(_ context.Context, filters clickhouse.CryptoInventoryFilters) (*clickhouse.CryptoAgility, error) {
	f.filters = filters
	return &clickhouse.CryptoAgility{Suites: 1}, f.err
}

func TestCryptoAgilityHandler(t *testing.T) {
	reader := &fakeCryptoAgilityReader{}
	handler := cryptoAgilityHandler(reader)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/crypto/agility?project=p&version=2&cluster=c", nil))
	if rec.Code != http.StatusOK || reader.filters.Project != "p" || reader.filters.Version != "2" || reader.filters.Cluster != "c" {
		t.Fatalf("status %d filters %+v", rec.Code, reader.filters)
	}
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/crypto/agility?suite_class=pqc", nil))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("asset filter status: %d", rec.Code)
	}
	reader.err = errors.New("db down")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/crypto/agility", nil))
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("database error status: %d", rec.Code)
	}
}
