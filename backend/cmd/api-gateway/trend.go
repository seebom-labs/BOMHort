package main

import (
	"context"
	"encoding/csv"
	"errors"
	"log"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/seebom-labs/bomhort/backend/internal/clickhouse"
	"github.com/seebom-labs/bomhort/backend/pkg/dto"
)

// Trend over time (#518).
//
// GET /api/v1/stats/trend?granularity=day|week|month&from=&to=
//     [&cluster=&namespace=&project=&parent=&tag=][&format=csv]
// GET /api/v1/projects/{name}/trend[?format=csv]
//
// from and to are dates (YYYY-MM-DD, UTC) and both are inclusive. The
// default range is the last defaultTrendDays days up to today. Buckets are
// aligned to midnight UTC: a week starts on Monday, a month on its first day.

const (
	// maxTrendBuckets bounds the response: a year of days.
	maxTrendBuckets  = 366
	defaultTrendDays = 90
	trendDateLayout  = "2006-01-02"
)

type trendRange struct {
	granularity string
	from, to    time.Time
	starts      []time.Time
	end         time.Time
}

// parseTrendRange validates granularity, from and to and computes the bucket
// starts. A non empty message means the request is a 400.
func parseTrendRange(q url.Values, now time.Time) (trendRange, string) {
	tr := trendRange{granularity: q.Get("granularity")}
	if tr.granularity == "" {
		tr.granularity = "day"
	}
	if tr.granularity != "day" && tr.granularity != "week" && tr.granularity != "month" {
		return tr, "Invalid granularity (expected day, week or month)"
	}

	today := now.UTC().Truncate(24 * time.Hour)
	tr.to = today
	if s := q.Get("to"); s != "" {
		d, err := time.Parse(trendDateLayout, s)
		if err != nil {
			return tr, "Invalid to (expected YYYY-MM-DD)"
		}
		tr.to = d
	}
	tr.from = tr.to.AddDate(0, 0, -(defaultTrendDays - 1))
	if s := q.Get("from"); s != "" {
		d, err := time.Parse(trendDateLayout, s)
		if err != nil {
			return tr, "Invalid from (expected YYYY-MM-DD)"
		}
		tr.from = d
	}
	if tr.from.After(tr.to) {
		return tr, "Invalid range (from is after to)"
	}

	for start := bucketStart(tr.from, tr.granularity); !start.After(tr.to); start = nextBucket(start, tr.granularity) {
		if len(tr.starts) == maxTrendBuckets {
			return tr, "Too many buckets (at most 366; use a coarser granularity or a shorter range)"
		}
		tr.starts = append(tr.starts, start)
	}
	tr.end = nextBucket(tr.starts[len(tr.starts)-1], tr.granularity)
	return tr, ""
}

// bucketStart is the start of the bucket containing the date d.
func bucketStart(d time.Time, granularity string) time.Time {
	switch granularity {
	case "week":
		// time.Weekday counts from Sunday; ISO weeks start on Monday.
		return d.AddDate(0, 0, -((int(d.Weekday()) + 6) % 7))
	case "month":
		return time.Date(d.Year(), d.Month(), 1, 0, 0, 0, 0, time.UTC)
	}
	return d
}

func nextBucket(start time.Time, granularity string) time.Time {
	switch granularity {
	case "week":
		return start.AddDate(0, 0, 7)
	case "month":
		return start.AddDate(0, 1, 0)
	}
	return start.AddDate(0, 0, 1)
}

type trendQueryFunc func(ctx context.Context, f clickhouse.VulnFilter, starts []time.Time, end time.Time) ([]dto.TrendPoint, error)

type projectTrendQueryFunc func(ctx context.Context, name string) (*dto.ProjectTrend, error)

// trendFormat reads ?format=: "" is JSON, csv is CSV, anything else a 400.
func trendFormat(w http.ResponseWriter, q url.Values) (csvOut, ok bool) {
	format := q.Get("format")
	if format != "" && !reportFormats[format] {
		writeError(w, http.StatusBadRequest, "Invalid format (expected csv)")
		return false, false
	}
	return format == "csv", true
}

var trendCSVHeader = []string{
	"start", "end", "sboms_ingested",
	"critical", "high", "medium", "low", "total",
	"suppressed_by_vex", "license_violations",
}

func trendHandler(filter vulnFilterFunc, query trendQueryFunc, now func() time.Time) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		csvOut, ok := trendFormat(w, q)
		if !ok {
			return
		}
		tr, msg := parseTrendRange(q, now())
		if msg != "" {
			writeError(w, http.StatusBadRequest, msg)
			return
		}
		f, status, msg := filter(r)
		if status != 0 {
			writeError(w, status, msg)
			return
		}
		points, err := query(r.Context(), f, tr.starts, tr.end)
		if err != nil {
			log.Printf("ERROR: trend: %v", err)
			writeError(w, http.StatusInternalServerError, "Failed to fetch trend")
			return
		}
		if csvOut {
			records := make([][]string, 0, len(points))
			for _, p := range points {
				records = append(records, []string{
					p.Start, p.End, u64(p.SBOMsIngested),
					u64(p.Findings.Critical), u64(p.Findings.High), u64(p.Findings.Medium), u64(p.Findings.Low), u64(p.Findings.Total),
					u64(p.SuppressedByVEX), u64(p.LicenseViolations),
				})
			}
			writeCSV(w, "bomhort-trend-"+now().UTC().Format(trendDateLayout)+".csv", trendCSVHeader, records)
			return
		}
		writeJSON(w, http.StatusOK, dto.TrendSeries{
			Granularity: tr.granularity,
			From:        tr.from.Format(trendDateLayout),
			To:          tr.to.Format(trendDateLayout),
			Points:      points,
		})
	}
}

var projectTrendCSVHeader = []string{
	"version", "sbom_id", "ingested_at", "packages",
	"critical", "high", "medium", "low", "total",
	"new", "fixed", "suppressed_by_vex", "license_violations",
}

func projectTrendHandler(query projectTrendQueryFunc, now func() time.Time) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		csvOut, ok := trendFormat(w, r.URL.Query())
		if !ok {
			return
		}
		name := sanitizeProjectName(r.PathValue("name"))
		if name == "" {
			writeError(w, http.StatusBadRequest, "Invalid project name")
			return
		}
		trend, err := query(r.Context(), name)
		if err != nil {
			if errors.Is(err, clickhouse.ErrSBOMNotFound) {
				writeError(w, http.StatusNotFound, "Project not found")
				return
			}
			log.Printf("ERROR: project trend for %s: %v", sanitizeLogParam(name), err)
			writeError(w, http.StatusInternalServerError, "Failed to fetch project trend")
			return
		}
		if csvOut {
			records := make([][]string, 0, len(trend.Points))
			for _, p := range trend.Points {
				records = append(records, []string{
					p.Version, p.SBOMID, p.IngestedAt, u64(p.Packages),
					u64(p.Findings.Critical), u64(p.Findings.High), u64(p.Findings.Medium), u64(p.Findings.Low), u64(p.Findings.Total),
					u64(p.New), u64(p.Fixed), u64(p.SuppressedByVEX), u64(p.LicenseViolations),
				})
			}
			writeCSV(w, "bomhort-project-trend-"+now().UTC().Format(trendDateLayout)+".csv", projectTrendCSVHeader, records)
			return
		}
		writeJSON(w, http.StatusOK, trend)
	}
}

func u64(n uint64) string { return strconv.FormatUint(n, 10) }

// writeCSV writes a small, fully built CSV download. Every cell goes through
// csvSafe: a project version comes from an uploaded SBOM and must not run as
// a spreadsheet formula.
func writeCSV(w http.ResponseWriter, filename string, header []string, records [][]string) {
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": filename}))
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	cw := csv.NewWriter(w)
	if err := cw.Write(header); err != nil {
		log.Printf("WARNING: trend csv: %v", err)
		return
	}
	for _, rec := range records {
		for i := range rec {
			rec[i] = csvSafe(rec[i])
		}
		if err := cw.Write(rec); err != nil {
			log.Printf("WARNING: trend csv: %v", err)
			return
		}
	}
	cw.Flush()
	if err := cw.Error(); err != nil {
		log.Printf("WARNING: trend csv: %v", err)
	}
}
