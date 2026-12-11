package main

import (
	"context"
	"log"
	"net/http"

	"github.com/seebom-labs/bomhort/backend/internal/clickhouse"
	"github.com/seebom-labs/bomhort/backend/internal/integrity"
	"github.com/seebom-labs/bomhort/backend/pkg/dto"
)

// integrityQuerier is the slice of the ClickHouse client the integrity
// endpoints use (#516), so tests exercise them without a database.
type integrityQuerier interface {
	QueryPackageIntegrity(ctx context.Context, f clickhouse.IntegrityFilter, page, pageSize uint64) (*dto.PaginatedResponse[dto.PackageIntegrityItem], error)
	QueryPackageIntegritySummary(ctx context.Context, f clickhouse.IntegrityFilter) (map[string]uint64, error)
}

var integrityStatuses = map[string]bool{
	string(integrity.Verified): true, string(integrity.Mismatch): true,
	string(integrity.Unverifiable): true, string(integrity.Unchecked): true,
}

// registerIntegrityRoutes serves package integrity (#516):
//
//	GET /api/v1/packages/integrity          packages with hash and status, ?integrity= filter
//	GET /api/v1/packages/integrity/summary  package count per status
//
// Both accept sbom_id, project, cluster and namespace scopes.
func registerIntegrityRoutes(mux *http.ServeMux, q integrityQuerier) {
	mux.HandleFunc("GET /api/v1/packages/integrity", func(w http.ResponseWriter, r *http.Request) {
		f, ok := integrityFilterFrom(w, r)
		if !ok {
			return
		}
		page := parseUint64(r.URL.Query().Get("page"), 1)
		pageSize := clampPageSize(parseUint64(r.URL.Query().Get("page_size"), 50))
		resp, err := q.QueryPackageIntegrity(r.Context(), f, page, pageSize)
		if err != nil {
			log.Printf("ERROR: package integrity: %v", err)
			writeError(w, http.StatusInternalServerError, "Failed to fetch package integrity")
			return
		}
		writeJSON(w, http.StatusOK, resp)
	})

	mux.HandleFunc("GET /api/v1/packages/integrity/summary", func(w http.ResponseWriter, r *http.Request) {
		f, ok := integrityFilterFrom(w, r)
		if !ok {
			return
		}
		counts, err := q.QueryPackageIntegritySummary(r.Context(), f)
		if err != nil {
			log.Printf("ERROR: package integrity summary: %v", err)
			writeError(w, http.StatusInternalServerError, "Failed to fetch package integrity summary")
			return
		}
		writeJSON(w, http.StatusOK, counts)
	})
}

func integrityFilterFrom(w http.ResponseWriter, r *http.Request) (clickhouse.IntegrityFilter, bool) {
	q := r.URL.Query()
	f := clickhouse.IntegrityFilter{
		SBOMID:    q.Get("sbom_id"),
		Project:   q.Get("project"),
		Cluster:   q.Get("cluster"),
		Namespace: q.Get("namespace"),
		Status:    q.Get("integrity"),
	}
	if f.SBOMID != "" && !isValidUUID(f.SBOMID) {
		writeError(w, http.StatusBadRequest, "Invalid SBOM ID")
		return f, false
	}
	if f.Status != "" && !integrityStatuses[f.Status] {
		writeError(w, http.StatusBadRequest, "integrity must be one of verified, mismatch, unverifiable, unchecked")
		return f, false
	}
	return f, true
}
