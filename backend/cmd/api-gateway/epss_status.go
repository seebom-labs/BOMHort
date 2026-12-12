package main

import (
	"context"
	"log"
	"net/http"

	"github.com/seebom-labs/bomhort/backend/pkg/dto"
)

type epssStatusQuerier interface {
	QueryEPSSStatus(ctx context.Context) (*dto.EPSSStatusResponse, error)
}

// epssStatusHandler serves GET /api/v1/epss/status: whether EPSS scores are
// loaded, so a client can tell "not loaded" from "this CVE has no score"
// (#64).
func epssStatusHandler(q epssStatusQuerier) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		status, err := q.QueryEPSSStatus(r.Context())
		if err != nil {
			log.Printf("ERROR: EPSS status: %v", err)
			writeError(w, http.StatusInternalServerError, "Failed to fetch EPSS status")
			return
		}
		writeJSON(w, http.StatusOK, status)
	}
}
