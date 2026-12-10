package main

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/seebom-labs/bomhort/backend/internal/clickhouse"
)

type fakeCertificateReader struct {
	project    string
	historical bool
	filters    clickhouse.CryptoInventoryFilters
	cutoff     time.Time
	page, size uint64
	err        error
}

func (f *fakeCertificateReader) QueryCryptoCertificatesFiltered(_ context.Context, filters clickhouse.CryptoInventoryFilters, cutoff time.Time, page, size uint64) (*clickhouse.CryptoInventory, error) {
	f.project, f.historical, f.cutoff, f.page, f.size = filters.Project, filters.Historical, cutoff, page, size
	f.filters = filters
	return &clickhouse.CryptoInventory{Data: []clickhouse.CryptoInventoryItem{}}, f.err
}

func TestCryptoCertificatesHandler(t *testing.T) {
	reader := &fakeCertificateReader{}
	handler := cryptoCertificatesHandler(reader)
	before := time.Now().UTC()
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/crypto/certificates?project=p&cluster=prod&namespace=ns&tag=cncf&historical=true&expires_within=30d&page=2&page_size=1000", nil))
	if rec.Code != http.StatusOK || reader.project != "p" || !reader.historical || reader.page != 2 || reader.size != 500 ||
		reader.filters.Cluster != "prod" || reader.filters.Namespace != "ns" || reader.filters.Tag != "cncf" ||
		reader.cutoff.Before(before.Add(30*24*time.Hour)) || reader.cutoff.After(time.Now().UTC().Add(30*24*time.Hour)) {
		t.Fatalf("status %d reader %+v", rec.Code, reader)
	}
	for _, query := range []string{"?expires_within=30", "?expires_within=-1d", "?expires_within=36501d", "?expires_within=1.5d", "?historical=1", "?class=pqc"} {
		rec = httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/crypto/certificates"+query, nil))
		if rec.Code != http.StatusBadRequest {
			t.Errorf("%s: status %d", query, rec.Code)
		}
	}
	reader.err = errors.New("db down")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/crypto/certificates", nil))
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("database error: %d", rec.Code)
	}
}
