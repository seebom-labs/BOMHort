package main

import (
	"context"
	"log"
	"net/http"

	"github.com/seebom-labs/bomhort/backend/internal/clickhouse"
)

type cryptoSummaryReader interface {
	QueryCryptoSummary(context.Context, clickhouse.CryptoInventoryFilters) (*clickhouse.CryptoSummary, error)
}

type cryptoAgilityReader interface {
	QueryCryptoAgility(context.Context, clickhouse.CryptoInventoryFilters) (*clickhouse.CryptoAgility, error)
}

func cryptoAgilityHandler(reader cryptoAgilityReader) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		filters, ok := cryptoInventoryFilters(w, r)
		if !ok {
			return
		}
		if hasCryptoAssetFilters(filters) {
			writeError(w, http.StatusBadRequest, "Agility does not accept asset filters")
			return
		}
		result, err := reader.QueryCryptoAgility(r.Context(), filters)
		if err != nil {
			log.Printf("ERROR: crypto agility: %v", err)
			writeError(w, http.StatusInternalServerError, "Failed to fetch crypto agility")
			return
		}
		writeJSON(w, http.StatusOK, result)
	}
}

func cryptoSummaryHandler(reader cryptoSummaryReader) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		filters, ok := cryptoInventoryFilters(w, r)
		if !ok {
			return
		}
		if hasCryptoAssetFilters(filters) {
			writeError(w, http.StatusBadRequest, "Summary does not accept asset filters")
			return
		}
		result, err := reader.QueryCryptoSummary(r.Context(), filters)
		if err != nil {
			log.Printf("ERROR: crypto summary: %v", err)
			writeError(w, http.StatusInternalServerError, "Failed to fetch crypto summary")
			return
		}
		writeJSON(w, http.StatusOK, result)
	}
}
