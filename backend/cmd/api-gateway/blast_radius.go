package main

import (
	"context"
	"encoding/csv"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/seebom-labs/bomhort/backend/internal/clickhouse"
	"github.com/seebom-labs/bomhort/backend/internal/purl"
	"github.com/seebom-labs/bomhort/backend/pkg/dto"
)

type blastRadiusQueryFunc func(
	ctx context.Context,
	packageName, purlFilter string,
	constraint clickhouse.VersionConstraint,
	page, pageSize uint64,
	allRows bool,
) (*dto.BlastRadiusResponse, error)

var blastRadiusCSVHeader = []string{
	"project_name", "version", "sbom_id", "purl",
	"dependency_scope", "dependency_depth", "known_vulnerabilities",
}

func blastRadiusHandler(query blastRadiusQueryFunc, now func() time.Time) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		pkg := strings.TrimSpace(q.Get("package"))
		if pkg == "" {
			writeError(w, http.StatusBadRequest, "Missing required query parameter 'package'")
			return
		}

		format := strings.ToLower(strings.TrimSpace(q.Get("format")))
		if format != "" && format != "json" && format != "csv" {
			writeError(w, http.StatusBadRequest, "Invalid format (expected json or csv)")
			return
		}

		purlFilter := strings.TrimSpace(q.Get("purl"))
		if purlFilter != "" {
			if _, ok := purl.Parse(purlFilter); !ok {
				writeError(w, http.StatusBadRequest, "Invalid purl query parameter")
				return
			}
		}

		constraint, err := clickhouse.ParseVersionConstraintWithPURL(q.Get("version"), purlFilter)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}

		isCSV := format == "csv"
		page, _ := strconv.ParseUint(q.Get("page"), 10, 64)
		pageSize, _ := strconv.ParseUint(q.Get("page_size"), 10, 64)
		if !isCSV {
			pageSize = clampPageSize(pageSize)
		}

		result, err := query(r.Context(), pkg, purlFilter, constraint, page, pageSize, isCSV)
		if err != nil {
			logRequestErrorf(r, "ERROR: blast radius package=%s: %v", sanitizeLogParam(pkg), err)
			writeError(w, http.StatusInternalServerError, "Failed to compute blast radius")
			return
		}

		if !isCSV {
			writeJSON(w, http.StatusOK, result)
			return
		}

		filename := "bomhort-blast-radius-" + now().UTC().Format("2006-01-02") + ".csv"
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": filename}))
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)

		cw := csv.NewWriter(w)
		if err := cw.Write(blastRadiusCSVHeader); err != nil {
			logRequestError(r, "WARNING: blast radius CSV header", err)
			return
		}
		for _, proj := range result.Projects {
			rec := []string{
				csvSafe(proj.ProjectName),
				csvSafe(proj.Version),
				csvSafe(proj.SBOMID),
				csvSafe(proj.PURL),
				csvSafe(proj.DependencyScope),
				strconv.FormatUint(uint64(proj.DependencyDepth), 10),
				csvSafe(strings.Join(proj.KnownVulnerabilities, ";")),
			}
			if err := cw.Write(rec); err != nil {
				logRequestError(r, "WARNING: blast radius CSV row", err)
				return
			}
		}
		cw.Flush()
		if err := cw.Error(); err != nil {
			logRequestError(r, "WARNING: blast radius CSV flush", err)
		}
	}
}
