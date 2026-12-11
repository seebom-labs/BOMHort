package main

import (
	"context"
	"fmt"
	"log"
	"net/http"

	"github.com/seebom-labs/bomhort/backend/internal/clickhouse"
	"github.com/seebom-labs/bomhort/backend/internal/cryptolibrary"
	"github.com/seebom-labs/bomhort/backend/internal/rulesource"
)

func loadCryptoLibraries(ctx context.Context, path string) (*cryptolibrary.Catalog, error) {
	if path == "" {
		return cryptolibrary.Default()
	}
	source, err := rulesource.New(rulesource.Options{Paths: []string{path}})
	if err != nil {
		return nil, err
	}
	data, err := source.Fetch(ctx)
	if err != nil {
		return nil, fmt.Errorf("read catalogue: %w", err)
	}
	return cryptolibrary.Parse(data)
}

type cryptoLibrariesReader interface {
	QueryCryptoLibraries(context.Context, *cryptolibrary.Catalog, clickhouse.CryptoLibraryFilters, uint64, uint64) (*clickhouse.CryptoLibraries, error)
}

type cryptoLibrarySummaryReader interface {
	QueryCryptoLibrarySummary(context.Context, *cryptolibrary.Catalog, clickhouse.CryptoLibraryFilters, uint64, uint64) (*clickhouse.CryptoLibrarySummary, error)
}

func cryptoLibraryRequest(w http.ResponseWriter, r *http.Request) (clickhouse.CryptoLibraryFilters, uint64, uint64, bool) {
	historical := r.URL.Query().Get("historical")
	if historical != "" && historical != "true" && historical != "false" {
		writeError(w, http.StatusBadRequest, "Invalid historical value")
		return clickhouse.CryptoLibraryFilters{}, 0, 0, false
	}
	page := parseUint64(r.URL.Query().Get("page"), 1)
	if page == 0 {
		page = 1
	}
	size := clampPageSize(parseUint64(r.URL.Query().Get("page_size"), 50))
	if size > 50 {
		size = 50
	}
	return clickhouse.CryptoLibraryFilters{
		Project: r.URL.Query().Get("project"), Version: r.URL.Query().Get("version"),
		Cluster: r.URL.Query().Get("cluster"), Namespace: r.URL.Query().Get("namespace"), Tag: r.URL.Query().Get("tag"), Historical: historical == "true",
	}, page, size, true
}

func cryptoLibrariesHandler(reader cryptoLibrariesReader, catalog *cryptolibrary.Catalog) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		filters, page, size, ok := cryptoLibraryRequest(w, r)
		if !ok {
			return
		}
		result, err := reader.QueryCryptoLibraries(r.Context(), catalog, filters, page, size)
		if err != nil {
			log.Printf("ERROR: crypto libraries: %v", err)
			writeError(w, http.StatusInternalServerError, "Failed to fetch crypto libraries")
			return
		}
		writeJSON(w, http.StatusOK, result)
	}
}

func cryptoLibrarySummaryHandler(reader cryptoLibrarySummaryReader, catalog *cryptolibrary.Catalog) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		filters, page, size, ok := cryptoLibraryRequest(w, r)
		if !ok {
			return
		}
		result, err := reader.QueryCryptoLibrarySummary(r.Context(), catalog, filters, page, size)
		if err != nil {
			log.Printf("ERROR: crypto library summary: %v", err)
			writeError(w, http.StatusInternalServerError, "Failed to fetch crypto library summary")
			return
		}
		writeJSON(w, http.StatusOK, result)
	}
}
