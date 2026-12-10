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

// EPSS scores per CVE (epss_scores, migration 039).
//
// Only the newest stored day is current. A day is written as one INSERT,
// so readers never see half a day as the newest one.
const currentEPSSScores = `(
	SELECT cve_id, epss_score, epss_percentile, score_date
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

// LatestEPSSDate returns the newest stored score day, or the zero time when
// the table is empty.
func (c *Client) LatestEPSSDate(ctx context.Context) (time.Time, error) {
	var n uint64
	var d time.Time
	if err := c.Conn.QueryRow(ctx, `SELECT count(), max(score_date) FROM epss_scores`).Scan(&n, &d); err != nil {
		return time.Time{}, fmt.Errorf("failed to query latest EPSS day: %w", err)
	}
	if n == 0 {
		return time.Time{}, nil
	}
	return d.UTC(), nil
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

// epssScore is the current EPSS score of one CVE.
type epssScore struct {
	Score      float32
	Percentile float32
	Date       string
}

// QueryEPSSScores returns the current EPSS score of each of ids (CVE ids;
// other ids match nothing), keyed by CVE id.
func (c *Client) QueryEPSSScores(ctx context.Context, ids []string) (map[string]epssScore, error) {
	out := make(map[string]epssScore)
	if len(ids) == 0 {
		return out, nil
	}
	rows, err := c.Conn.Query(ctx, `
		SELECT cve_id, epss_score, epss_percentile, score_date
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
		if err := rows.Scan(&cve, &s.Score, &s.Percentile, &d); err != nil {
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
		it.EPSSScore, it.EPSSPercentile, it.EPSSDate = nil, nil, ""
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
		it.EPSSScore, it.EPSSPercentile, it.EPSSDate = &score, &pct, best.Date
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
