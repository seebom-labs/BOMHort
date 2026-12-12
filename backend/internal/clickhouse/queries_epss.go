package clickhouse

import (
	"context"
	"fmt"
	"sort"
	"time"

	"github.com/seebom-labs/bomhort/backend/internal/epss"
	"github.com/seebom-labs/bomhort/backend/internal/exploit"
	"github.com/seebom-labs/bomhort/backend/pkg/dto"
)

// EPSS scores per CVE (epss_scores, migration 043).
//
// Only the newest stored day is current. A day is written as one INSERT,
// so readers never see half a day as the newest one.
const currentEPSSScores = `(
	SELECT cve_id, epss_score, epss_percentile, score_date, model_version
	FROM epss_scores FINAL
	WHERE score_date = (SELECT max(score_date) FROM epss_scores)
)`

// epssByVulnID is the highest current EPSS score per vuln_id, matched by the
// vuln_id or any alias. Joined into the finding listing only when it is
// sorted by EPSS; the other listings look scores up after the query.
const epssByVulnID = `(
	SELECT f.vuln_id AS vuln_id, max(e.epss_score) AS epss_score
	FROM (
		SELECT DISTINCT vuln_id, arrayJoin(arrayConcat([vuln_id], aliases)) AS match_id
		FROM vulnerabilities FINAL
	) AS f
	INNER JOIN ` + currentEPSSScores + ` AS e ON e.cve_id = f.match_id
	GROUP BY f.vuln_id
)`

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
	out := make(map[string]epssScore)
	if len(ids) == 0 {
		return out, nil
	}
	rows, err := c.Conn.Query(ctx, `
		SELECT cve_id, epss_score, epss_percentile, score_date, model_version
		FROM `+currentEPSSScores+`
		WHERE cve_id IN (?)
	`, ids)
	if err != nil {
		return nil, fmt.Errorf("failed to query EPSS scores: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var cve string
		var s epssScore
		var d time.Time
		if err := rows.Scan(&cve, &s.Score, &s.Percentile, &d, &s.ModelVersion); err != nil {
			return nil, fmt.Errorf("failed to scan EPSS score: %w", err)
		}
		s.Date = d.UTC().Format(time.DateOnly)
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
// and EPSS scores — to items.
func (c *Client) enrichFindings(ctx context.Context, items []dto.VulnerabilityListItem) error {
	if len(items) == 0 {
		return nil
	}
	ids := exploitLookupIDs(items)
	refs, err := c.QueryExploitRefs(ctx, ids)
	if err != nil {
		return err
	}
	attachExploits(items, refs)
	scores, err := c.QueryEPSSScores(ctx, ids)
	if err != nil {
		return err
	}
	attachEPSS(items, scores)
	return nil
}
