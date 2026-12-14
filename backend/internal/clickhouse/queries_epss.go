package clickhouse

import (
	"context"
	"fmt"
	"sort"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2"
	"github.com/ClickHouse/clickhouse-go/v2/ext"
	"github.com/ClickHouse/clickhouse-go/v2/lib/column"

	"github.com/seebom-labs/bomhort/backend/internal/epss"
	"github.com/seebom-labs/bomhort/backend/internal/exploit"
	"github.com/seebom-labs/bomhort/backend/pkg/dto"
)

// EPSS scores per CVE (epss_scores, migration 044).
//
// Only the newest stored day is current. A day is written as one INSERT,
// so readers never see half a day as the newest one.
const currentEPSSScores = `(
	SELECT cve_id, epss_score, epss_percentile, score_date, model_version
	FROM epss_scores FINAL
	WHERE score_date = (SELECT max(score_date) FROM epss_scores)
)`

// findingCVEIDs is every id a finding names, grouped per vuln_id: one row
// per (vuln_id, id). Grouping first keeps it to the distinct vuln_ids, a few
// thousand rows, however many SBOMs repeat them. FINAL: the refresher
// rewrites a finding when its aliases change, and an older row that is not
// merged away yet must not lend the finding an alias it no longer has.
const findingCVEIDs = `(
	SELECT vuln_id, arrayJoin(ids) AS match_id
	FROM (
		SELECT vuln_id, groupUniqArrayArray(arrayConcat([vuln_id], aliases)) AS ids
		FROM vulnerabilities FINAL
		GROUP BY vuln_id
	)
)`

// epssByVulnID is the highest current EPSS score per vuln_id, matched by the
// vuln_id or any alias. The scores are the join's left side and are
// streamed; the hash table holds the findings' ids only.
const epssByVulnID = `
	SELECT f.vuln_id AS vuln_id, max(e.epss_score) AS epss_score
	FROM ` + currentEPSSScores + ` AS e
	INNER JOIN ` + findingCVEIDs + ` AS f ON f.match_id = e.cve_id
	GROUP BY f.vuln_id
`

// epssSortTable names the external table withEPSSSortTable sends; the
// finding listing sorted by EPSS joins it.
const epssSortTable = "epss_by_vuln"

// withEPSSSortTable runs epssByVulnID and returns ctx carrying its rows as
// an external table (epssSortTable) for the listing sorted by EPSS.
//
// The listing used to compute the same rows in a subquery. Its memory added
// to the listing's own sort and a 350,000-finding export needed about
// 880 MiB, past the gateway's 512 MiB query limit. As its own query it runs
// first and releases its memory; the listing then joins a table of one row
// per scored vuln_id and costs what the default order costs.
func (c *Client) withEPSSSortTable(ctx context.Context) (context.Context, error) {
	tbl, err := ext.NewTable(epssSortTable,
		ext.Column("vuln_id", column.Type("String")),
		ext.Column("epss_score", column.Type("Float32")))
	if err != nil {
		return nil, fmt.Errorf("failed to create EPSS sort table: %w", err)
	}
	rows, err := c.Conn.Query(ctx, epssByVulnID)
	if err != nil {
		return nil, fmt.Errorf("failed to query EPSS scores per vuln_id: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		var score float32
		if err := rows.Scan(&id, &score); err != nil {
			return nil, fmt.Errorf("failed to scan EPSS score per vuln_id: %w", err)
		}
		if err := tbl.Append(id, score); err != nil {
			return nil, fmt.Errorf("failed to append EPSS score per vuln_id: %w", err)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("EPSS scores per vuln_id: %w", err)
	}
	return clickhouse.Context(ctx, clickhouse.WithExternalTable(tbl)), nil
}

// LatestEPSSDay returns the newest stored score day and its number of
// scores, or the zero time when the table is empty.
func (c *Client) LatestEPSSDay(ctx context.Context) (time.Time, int, error) {
	var n uint64
	var d time.Time
	if err := c.Conn.QueryRow(ctx, `SELECT count(), any(score_date) FROM `+currentEPSSScores).Scan(&n, &d); err != nil {
		return time.Time{}, 0, fmt.Errorf("failed to query latest EPSS day: %w", err)
	}
	if n == 0 {
		return time.Time{}, 0, nil
	}
	return d.UTC(), int(n), nil
}

// InsertEPSSScores writes one day in a single batch: one INSERT is one
// block, so the day becomes current all at once.
func (c *Client) InsertEPSSScores(ctx context.Context, snap *epss.Snapshot) error {
	if snap == nil || len(snap.Scores) == 0 {
		return nil
	}
	batch, err := c.Conn.PrepareBatch(ctx,
		`INSERT INTO epss_scores (score_date, cve_id, epss_score, epss_percentile, model_version)`)
	if err != nil {
		return fmt.Errorf("failed to prepare epss_scores batch: %w", err)
	}
	for _, s := range snap.Scores {
		if err := batch.Append(snap.Date, s.CVEID, s.Score, s.Percentile, snap.ModelVersion); err != nil {
			return fmt.Errorf("failed to append EPSS score %s: %w", s.CVEID, err)
		}
	}
	return batch.Send()
}

// PruneEPSSScores deletes every day before keepFrom. The table is
// partitioned by day, so this drops whole parts.
func (c *Client) PruneEPSSScores(ctx context.Context, keepFrom time.Time) error {
	if err := c.Conn.Exec(ctx,
		"ALTER TABLE epss_scores DELETE WHERE score_date < ? SETTINGS mutations_sync = 1",
		keepFrom.UTC().Format(time.DateOnly)); err != nil {
		return fmt.Errorf("failed to prune EPSS scores: %w", err)
	}
	return nil
}

// RecordEPSSSync stores the outcome of one sync. epss_sync_status keeps the
// newest attempt per outcome.
func (c *Client) RecordEPSSSync(ctx context.Context, a epss.Attempt) error {
	batch, err := c.Conn.PrepareBatch(ctx,
		`INSERT INTO epss_sync_status (source, status, last_attempt_at, last_error)`)
	if err != nil {
		return fmt.Errorf("failed to prepare epss_sync_status batch: %w", err)
	}
	if err := batch.Append(epss.Source, a.Status, a.At.UTC().Truncate(time.Second), a.Error); err != nil {
		return fmt.Errorf("failed to append EPSS sync status: %w", err)
	}
	return batch.Send()
}

// storedEPSSDay describes the day served on findings.
type storedEPSSDay struct {
	Date         time.Time
	ModelVersion string
	Count        uint64
}

// QueryEPSSStatus reports whether EPSS scores are loaded, for
// GET /api/v1/epss/status.
func (c *Client) QueryEPSSStatus(ctx context.Context) (*dto.EPSSStatusResponse, error) {
	rows, err := c.Conn.Query(ctx, `
		SELECT status, last_attempt_at, last_error
		FROM epss_sync_status FINAL
		WHERE source = ?
	`, epss.Source)
	if err != nil {
		return nil, fmt.Errorf("failed to query EPSS sync status: %w", err)
	}
	defer rows.Close()
	var attempts []epss.Attempt
	for rows.Next() {
		var a epss.Attempt
		if err := rows.Scan(&a.Status, &a.At, &a.Error); err != nil {
			return nil, fmt.Errorf("failed to scan EPSS sync status: %w", err)
		}
		attempts = append(attempts, a)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("EPSS sync status rows: %w", err)
	}

	var day storedEPSSDay
	if err := c.Conn.QueryRow(ctx, `
		SELECT count(), any(score_date), any(model_version)
		FROM `+currentEPSSScores+`
	`).Scan(&day.Count, &day.Date, &day.ModelVersion); err != nil {
		return nil, fmt.Errorf("failed to query stored EPSS day: %w", err)
	}
	status := epssStatus(attempts, day)
	return &status, nil
}

// epssStatus builds the status response from the newest attempt per
// outcome and the stored day.
func epssStatus(attempts []epss.Attempt, day storedEPSSDay) dto.EPSSStatusResponse {
	var out dto.EPSSStatusResponse
	if day.Count > 0 {
		out.ScoreDate = day.Date.UTC().Format(time.DateOnly)
		out.ModelVersion = day.ModelVersion
		out.ScoreCount = day.Count
	}
	var last, success *epss.Attempt
	for i := range attempts {
		a := &attempts[i]
		if last == nil || a.At.After(last.At) {
			last = a
		}
		if (a.Status == epss.StatusLoaded || a.Status == epss.StatusUnchanged) &&
			(success == nil || a.At.After(success.At)) {
			success = a
		}
	}
	if last != nil {
		out.LastResult = last.Status
		out.LastAttemptAt = last.At.UTC().Format(time.RFC3339)
		out.LastError = last.Error // only a failure has one
	}
	if success != nil {
		out.LastSuccessAt = success.At.UTC().Format(time.RFC3339)
	}
	switch {
	case last != nil && last.Status == epss.StatusSkipped:
		out.State = "disabled"
	case last != nil && last.Status == epss.StatusFailed:
		out.State = "sync_failed"
	case day.Count == 0:
		out.State = "missing"
	default:
		out.State = "ok"
	}
	return out
}

// epssScore is the current EPSS score of one CVE.
type epssScore struct {
	Score        float32
	Percentile   float32
	Date         string
	ModelVersion string
}

// QueryEPSSScores returns the current EPSS score of each of ids (CVE ids;
// other ids match nothing), keyed by CVE id.
func (c *Client) QueryEPSSScores(ctx context.Context, ids []string) (map[string]epssScore, error) {
	if len(ids) == 0 {
		return map[string]epssScore{}, nil
	}
	return c.queryEPSSScores(ctx, `
		SELECT cve_id, epss_score, epss_percentile, score_date, model_version
		FROM `+currentEPSSScores+`
		WHERE cve_id IN (?)
	`, ids)
}

// epssPreloadMax bounds the scores an export holds in the gateway's memory.
var epssPreloadMax = 100_000

// preloadEPSSScores returns the current score of every CVE a finding names,
// for an export. A lookup reads the whole day whenever its CVEs are spread
// over the table, as they are in a batch of findings, so one load replaces
// a lookup per batch; at 350,000 findings those took about half the
// export's time.
// It returns nil when more than epssPreloadMax CVEs are scored; the export
// then looks scores up per batch.
func (c *Client) preloadEPSSScores(ctx context.Context) (map[string]epssScore, error) {
	scores, err := c.queryEPSSScores(ctx, `
		SELECT cve_id, epss_score, epss_percentile, score_date, model_version
		FROM `+currentEPSSScores+`
		WHERE cve_id IN (SELECT match_id FROM `+findingCVEIDs+`)
		LIMIT ?
	`, epssPreloadMax+1)
	if err != nil || len(scores) > epssPreloadMax {
		return nil, err
	}
	return scores, nil
}

// queryEPSSScores runs a query returning (cve_id, epss_score,
// epss_percentile, score_date, model_version) rows, keyed by CVE id.
func (c *Client) queryEPSSScores(ctx context.Context, query string, args ...any) (map[string]epssScore, error) {
	rows, err := c.Conn.Query(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("failed to query EPSS scores: %w", err)
	}
	defer rows.Close()
	out := make(map[string]epssScore)
	// Every row has the same day and model: keep one copy of each string
	// instead of one per score.
	var date, model string
	for rows.Next() {
		var cve string
		var s epssScore
		var d time.Time
		if err := rows.Scan(&cve, &s.Score, &s.Percentile, &d, &s.ModelVersion); err != nil {
			return nil, fmt.Errorf("failed to scan EPSS score: %w", err)
		}
		if day := d.UTC().Format(time.DateOnly); day != date {
			date = day
		}
		if s.ModelVersion != model {
			model = s.ModelVersion
		}
		s.Date, s.ModelVersion = date, model
		out[cve] = s
	}
	return out, rows.Err()
}

// attachEPSS sets the EPSS fields of every item from scores (keyed by CVE
// id). A finding whose vuln_id and aliases name several scored CVEs gets the
// highest score. A finding without a score keeps the fields empty, so an
// unscored finding stays apart from one scored 0.
func attachEPSS(items []dto.VulnerabilityListItem, scores map[string]epssScore) {
	for i := range items {
		it := &items[i]
		it.EPSSScore, it.EPSSPercentile, it.EPSSDate, it.EPSSModelVersion = nil, nil, "", ""
		var best *epssScore
		for _, id := range append([]string{it.VulnID}, it.Aliases...) {
			cve, ok := exploit.NormalizeCVE(id)
			if !ok {
				continue
			}
			if s, ok := scores[cve]; ok && (best == nil || s.Score > best.Score) {
				best = &s
			}
		}
		if best == nil {
			continue
		}
		score, pct := best.Score, best.Percentile
		it.EPSSScore, it.EPSSPercentile, it.EPSSDate, it.EPSSModelVersion = &score, &pct, best.Date, best.ModelVersion
	}
}

// sortByEPSS orders items by EPSS score, highest first, unscored last. The
// sort is stable, so the query's own order breaks ties.
func sortByEPSS(items []dto.VulnerabilityListItem) {
	score := func(it dto.VulnerabilityListItem) float32 {
		if it.EPSSScore == nil {
			return -1
		}
		return *it.EPSSScore
	}
	sort.SliceStable(items, func(a, b int) bool { return score(items[a]) > score(items[b]) })
}

// enrichFindings attaches the per-CVE reference data — public exploit code
// and EPSS scores — to items. A non-nil preloaded holds every current
// EPSS score items can name, so no lookup is needed.
func (c *Client) enrichFindings(ctx context.Context, items []dto.VulnerabilityListItem, preloaded map[string]epssScore) error {
	if len(items) == 0 {
		return nil
	}
	ids := exploitLookupIDs(items)
	refs, err := c.QueryExploitRefs(ctx, ids)
	if err != nil {
		return err
	}
	attachExploits(items, refs)
	scores := preloaded
	if scores == nil {
		if scores, err = c.QueryEPSSScores(ctx, ids); err != nil {
			return err
		}
	}
	attachEPSS(items, scores)
	return nil
}
