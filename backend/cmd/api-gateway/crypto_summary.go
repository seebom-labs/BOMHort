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

func cryptoSummaryHandler(reader cryptoSummaryReader) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		filters, ok := cryptoInventoryFilters(w, r)
		if !ok {
			return
		}
		if filters.Class != "" || filters.Search != "" {
			writeError(w, http.StatusBadRequest, "Summary does not accept a crypto class or name search")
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
