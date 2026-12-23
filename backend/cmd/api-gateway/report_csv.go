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
	"github.com/seebom-labs/bomhort/backend/pkg/dto"
)

// CSV export of the vulnerability listing (#266, carve-out of #62).
//
// GET /api/v1/reports/vulnerabilities?format=csv[&scope=…]
//
// The rows are exactly those of GET /api/v1/vulnerabilities (same query,
// same scope filter, every finding with its VEX status — there is no
// "effective only" filter there either, so the export and the UI cannot
// disagree). They are streamed from a single ClickHouse cursor straight into
// the response; nothing is accumulated, so an export of hundreds of
// thousands of findings costs the gateway one row of memory.

// vulnerabilityRows is the cursor the handler reads from; satisfied by
// *clickhouse.VulnerabilityCursor.
type vulnerabilityRows interface {
	Next() bool
	Item() dto.VulnerabilityListItem
	Err() error
	Close() error
}

type vulnerabilityStreamFunc func(ctx context.Context, scope string, f clickhouse.VulnFilter) (vulnerabilityRows, error)

// reportFormats are the accepted ?format= values. A whitelist so a future
// "pdf" is an addition, not a rework, and anything else is a clear 400.
var reportFormats = map[string]bool{"csv": true, "sarif": true}

// vulnerabilityCSVHeader: cve_id first — the id an auditor's questionnaire
// asks for (#412) — then OSV's id and every other alias. The remediation
// record (#413) sits at the end: what is being done, decided when, by whom.
// vex_status is renamed remediation_status, its register meaning; the column
// position is unchanged.
var vulnerabilityCSVHeader = []string{
	"cve_id", "vuln_id", "aliases", "severity", "purl", "summary",
	"fixed_version", "source_file", "discovered_at",
	"dependency_scope", "dependency_depth", "remediation_status",
	"reachability", "evidence_source", "evidence_ref", "evidence_at",
	"exploit_available", "exploit_sources",
	"action_statement", "action_statement_timestamp", "vex_author",
	"cvss_score", "cvss_vector", "cvss_version",
	"sla_status", "due_date", "days_remaining",
	"epss_score", "epss_percentile", "epss_date", "epss_model_version",
	"kev_listed", "kev_date_added", "kev_due_date", "kev_ransomware", "kev_sources",
}

func vulnerabilityCSVRecord(v dto.VulnerabilityListItem) []string {
	depth := ""
	if v.DependencyDepth != nil {
		depth = strconv.FormatUint(uint64(*v.DependencyDepth), 10)
	}
	cvssScore := ""
	if v.CVSSScore > 0 {
		cvssScore = strconv.FormatFloat(float64(v.CVSSScore), 'f', 1, 32)
	}
	daysRemaining := ""
	if v.DaysRemaining != nil {
		daysRemaining = strconv.Itoa(*v.DaysRemaining)
	}
	epssScore, epssPercentile := "", ""
	if v.EPSSScore != nil && v.EPSSPercentile != nil {
		epssScore = strconv.FormatFloat(float64(*v.EPSSScore), 'f', -1, 32)
		epssPercentile = strconv.FormatFloat(float64(*v.EPSSPercentile), 'f', -1, 32)
	}
	rec := []string{
		v.CVEID, v.VulnID, strings.Join(v.Aliases, ";"), v.Severity, v.PURL, v.Summary,
		v.FixedVersion, v.SourceFile, v.DiscoveredAt,
		v.DependencyScope, depth, v.VEXStatus,
		v.Reachability, v.EvidenceSource, v.EvidenceRef, v.EvidenceAt,
		strconv.FormatBool(v.ExploitAvailable), strings.Join(v.ExploitSources, ";"),
		v.VEXActionStatement, v.VEXActionStatementTimestamp, v.VEXAuthor,
		cvssScore, v.CVSSVector, v.CVSSVersion,
		v.SLAStatus, v.DueDate, daysRemaining,
		epssScore, epssPercentile, v.EPSSDate, v.EPSSModelVersion,
		strconv.FormatBool(v.KEVListed), v.KEVDateAdded, v.KEVDueDate,
		strconv.FormatBool(v.KEVRansomware), strings.Join(v.KEVSources, ";"),
	}
	for i := range rec {
		if vulnerabilityCSVHeader[i] == "days_remaining" {
			// days_remaining is a signed integer; negative values must stay numeric.
			continue
		}
		rec[i] = csvSafe(rec[i])
	}
	return rec
}

// csvSafe neutralises spreadsheet formula injection (CWE-1236): summaries
// come from OSV and PURLs and file names from uploaded SBOMs, and a cell
// starting with = + - @ (or a tab/CR) is executed as a formula when the
// export is opened in Excel or LibreOffice. A leading apostrophe makes the
// spreadsheet show it as text.
func csvSafe(s string) string {
	if s == "" {
		return s
	}
	switch s[0] {
	case '=', '+', '-', '@', '\t', '\r':
		return "'" + s
	}
	return s
}

// csvFlushEvery bounds how many rows sit in the csv.Writer buffer before
// they are pushed to the client.
const csvFlushEvery = 500

func vulnerabilityReportHandler(filter vulnFilterFunc, stream vulnerabilityStreamFunc, now func() time.Time) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		format := q.Get("format")
		if !reportFormats[format] {
			writeError(w, http.StatusBadRequest, "Invalid format (expected csv or sarif)")
			return
		}
		var sarifLimit, sarifOffset int
		if format == "sarif" {
			var pageErr string
			sarifLimit, sarifOffset, pageErr = parseSARIFPagination(r)
			if pageErr != "" {
				writeError(w, http.StatusBadRequest, pageErr)
				return
			}
		}
		scope, ok := parseScope(q.Get("scope"))
		if !ok {
			writeError(w, http.StatusBadRequest, "Invalid scope (expected direct, transitive, root or unknown)")
			return
		}
		exploitOnly, ok := parseExploit(q.Get("exploit"))
		if !ok {
			writeError(w, http.StatusBadRequest, invalidExploitMsg)
			return
		}
		source, ok := parseSource(q.Get("source"))
		if !ok {
			writeError(w, http.StatusBadRequest, "Invalid source (expected private or osv)")
			return
		}
		remStatus, ok := parseRemediationStatus(q.Get("status"))
		if !ok {
			writeError(w, http.StatusBadRequest, invalidStatusMsg)
			return
		}

		f, status, msg := filter(r)
		if status != 0 {
			writeError(w, status, msg)
			return
		}
		f.ExploitAvailable = exploitOnly
		f.Source = source
		f.Status = remStatus

		rows, err := stream(r.Context(), scope, f)
		if err != nil {
			logRequestError(r, "ERROR: vulnerability report", err)
			writeError(w, http.StatusInternalServerError, "Failed to export vulnerabilities")
			return
		}
		defer rows.Close()

		if format == "sarif" {
			col := newSARIFStreamCollector(sarifLimit)
			skipped := 0
			hasMore := false
			for rows.Next() {
				if skipped < sarifOffset {
					skipped++
					continue
				}
				if col.count >= sarifLimit {
					hasMore = true
					break
				}
				if err := col.add(rows.Item()); err != nil {
					logRequestError(r, "ERROR: build SARIF report", err)
					writeError(w, http.StatusInternalServerError, "Failed to export vulnerabilities")
					return
				}
			}
			if err := rows.Err(); err != nil {
				logRequestError(r, "ERROR: vulnerability report", err)
				writeError(w, http.StatusInternalServerError, "Failed to export vulnerabilities")
				return
			}
			filename := "bomhort-vulnerabilities-" + now().UTC().Format("2006-01-02") + ".sarif"
			setSARIFHeaders(w, r, filename, hasMore, sarifLimit, sarifOffset)
			w.WriteHeader(http.StatusOK)
			if err := col.writeTo(w); err != nil {
				logRequestError(r, "WARNING: vulnerability report", err)
			}
			return
		}

		filename := "bomhort-vulnerabilities-" + now().UTC().Format("2006-01-02") + ".csv"
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": filename}))
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)

		cw := csv.NewWriter(w)
		flusher, _ := w.(http.Flusher)
		flush := func() bool {
			cw.Flush()
			if err := cw.Error(); err != nil {
				logRequestError(r, "WARNING: vulnerability report aborted by client", err)
				return false
			}
			if flusher != nil {
				flusher.Flush()
			}
			return true
		}

		if err := cw.Write(vulnerabilityCSVHeader); err != nil {
			logRequestError(r, "WARNING: vulnerability report", err)
			return
		}
		n := 0
		for rows.Next() {
			if err := cw.Write(vulnerabilityCSVRecord(rows.Item())); err != nil {
				logRequestError(r, "WARNING: vulnerability report", err)
				return
			}
			n++
			if n%csvFlushEvery == 0 && !flush() {
				return
			}
		}
		if !flush() {
			return
		}
		// The status line is already sent; a failure now can only truncate
		// the file. Log it — the client sees a short CSV, and a half-written
		// report must not pass silently on the server side either.
		if err := rows.Err(); err != nil {
			logRequestError(r, "ERROR: vulnerability report truncated after "+strconv.Itoa(n)+" rows", err)
		}
	}
}
