package main

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/seebom-labs/bomhort/backend/internal/clickhouse"
	"github.com/seebom-labs/bomhort/backend/internal/cryptolibrary"
)

type fakeCryptoLibrariesReader struct {
	filters    clickhouse.CryptoLibraryFilters
	page, size uint64
	err        error
}

func (f *fakeCryptoLibrariesReader) QueryCryptoLibraries(_ context.Context, _ *cryptolibrary.Catalog, filters clickhouse.CryptoLibraryFilters, page, size uint64) (*clickhouse.CryptoLibraries, error) {
	f.filters, f.page, f.size = filters, page, size
	return &clickhouse.CryptoLibraries{Data: []clickhouse.CryptoLibraryItem{}, Page: page, PageSize: size}, f.err
}

func (f *fakeCryptoLibrariesReader) QueryCryptoLibrarySummary(_ context.Context, _ *cryptolibrary.Catalog, filters clickhouse.CryptoLibraryFilters, page, size uint64) (*clickhouse.CryptoLibrarySummary, error) {
	f.filters, f.page, f.size = filters, page, size
	return &clickhouse.CryptoLibrarySummary{Data: []clickhouse.CryptoLibrarySummaryItem{}, Page: page, PageSize: size}, f.err
}

func TestCryptoLibrariesHandler(t *testing.T) {
	catalog, err := cryptolibrary.Default()
	if err != nil {
		t.Fatal(err)
	}
	reader := &fakeCryptoLibrariesReader{}
	handler := cryptoLibrariesHandler(reader, catalog)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/crypto/libraries?project=p&version=1&cluster=prod&namespace=ns&tag=cncf&historical=true&page=2&page_size=500", nil))
	if rec.Code != http.StatusOK || reader.filters.Project != "p" || reader.filters.Version != "1" || reader.filters.Cluster != "prod" || reader.filters.Namespace != "ns" || reader.filters.Tag != "cncf" || !reader.filters.Historical || reader.page != 2 || reader.size != 50 {
		t.Fatalf("status %d, reader %+v", rec.Code, reader)
	}
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/crypto/libraries?historical=1", nil))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid parameter status %d", rec.Code)
	}
	reader.err = errors.New("db down")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/crypto/libraries", nil))
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("database error status %d", rec.Code)
	}
}

func TestCryptoLibrarySummaryHandler(t *testing.T) {
	catalog, err := cryptolibrary.Default()
	if err != nil {
		t.Fatal(err)
	}
	reader := &fakeCryptoLibrariesReader{}
	handler := cryptoLibrarySummaryHandler(reader, catalog)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/crypto/libraries/summary?project=p&version=2&cluster=c&namespace=n&tag=t&historical=true&page=2&page_size=100", nil))
	if rec.Code != http.StatusOK || reader.filters.Project != "p" || reader.filters.Version != "2" || reader.filters.Cluster != "c" || reader.filters.Namespace != "n" || reader.filters.Tag != "t" || !reader.filters.Historical || reader.page != 2 || reader.size != 50 {
		t.Fatalf("status %d, reader %+v", rec.Code, reader)
	}
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/crypto/libraries/summary?historical=1", nil))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid parameter status %d", rec.Code)
	}
	reader.err = errors.New("db down")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/crypto/libraries/summary", nil))
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("database error status %d", rec.Code)
	}
}

func TestLoadCryptoLibraries(t *testing.T) {
	if _, err := loadCryptoLibraries(context.Background(), ""); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "catalog.json")
	if _, err := loadCryptoLibraries(context.Background(), path); err == nil {
		t.Fatal("configured missing catalogue accepted")
	}
	if err := os.WriteFile(path, []byte(`[{"match":"pkg:cargo/custom","name":"Custom"}]`), 0600); err != nil {
		t.Fatal(err)
	}
	catalog, err := loadCryptoLibraries(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	if _, found := catalog.Match("pkg:cargo/custom@1", "1"); !found {
		t.Fatal("custom catalogue not loaded")
	}
}
