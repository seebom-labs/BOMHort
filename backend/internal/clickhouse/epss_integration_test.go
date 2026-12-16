package clickhouse

// Integration test for EPSS scores: a finding stored under its GO id gets
// the score of its CVE alias from the newest stored day, every listing
// sorts by it, and pruning keeps 30 days. Named *Seeded so CI's ClickHouse
// job runs it; skipped without CLICKHOUSE_HOST like the other query tests.

import (
	"context"
	"math/rand"
	"testing"
	"time"

	"github.com/seebom-labs/bomhort/backend/internal/epss"
	"github.com/seebom-labs/bomhort/backend/pkg/dto"
)

func TestEPSSScoresSeeded(t *testing.T) {
	c := testClient(t)
	ctx := context.Background()

	// Days far in the future so they are the newest days even next to real
	// feed data, and are removed again afterwards. The prune below removes
	// every older day, real ones included: run it on a test database only.
	base := time.Date(2090, 1, 1, 0, 0, 0, 0, time.UTC).AddDate(0, 0, rand.Intn(3000))
	t.Cleanup(func() {
		_ = c.Conn.Exec(ctx, "ALTER TABLE epss_scores DELETE WHERE score_date >= ? SETTINGS mutations_sync = 1",
			base.AddDate(0, 0, -40).Format(time.DateOnly))
	})

	// Two findings on one SBOM: the alias fixture's GO id, scored through
	// its CVE alias, and a CRITICAL finding stored under its CVE with a
	// lower score. The default order puts the CRITICAL one first; sorted by
	// EPSS, the alias finding must come first, so a listing that ignores the
	// sort, or a sort that matches the vuln_id only, fails.
	f := insertAliasFixture(t, c)
	direct := "CVE-2098-" + f.cveID[len("CVE-2099-"):]
	if err := c.Conn.Exec(ctx, `
		INSERT INTO vulnerabilities (discovered_at, sbom_id, source_file, purl, vuln_id,
			severity, summary, affected_versions, fixed_version, osv_json, aliases,
			cluster, namespace, project)
		SELECT discovered_at, sbom_id, source_file, purl, ?, 'CRITICAL', 'direct fixture',
			[], '', '{}', [], '', '', ''
		FROM vulnerabilities FINAL WHERE toString(sbom_id) = ? AND vuln_id = ?`,
		direct, f.sbomID, f.goID); err != nil {
		t.Fatal(err)
	}

	// Two LOW findings, after the others in the default order. multi names
	// two scored CVEs and sorts by the higher one, between the alias finding
	// and the CRITICAL one. stale is stored twice: an older row, not merged
	// away yet, names the day's top CVE, and the current row names none. Only
	// the current row counts, so stale is unscored and sorts last.
	suffix := f.cveID[len("CVE-2099-"):]
	multi, stale := "GHSA-fxm"+suffix+"-test", "GHSA-fxs"+suffix+"-test"
	multiHigh, multiLow, staleOld := "CVE-2097-"+suffix, "CVE-2096-"+suffix, "CVE-2095-"+suffix
	// A merge would fold stale's two rows into one before the listings run.
	if err := c.Conn.Exec(ctx, "SYSTEM STOP MERGES vulnerabilities"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Conn.Exec(ctx, "SYSTEM START MERGES vulnerabilities") })
	now := time.Now().UTC().Truncate(time.Second)
	for _, row := range []struct {
		id      string
		at      time.Time
		aliases []string
	}{
		{multi, now, []string{multiHigh, multiLow}},
		{stale, now.Add(-time.Hour), []string{staleOld}},
		{stale, now.Add(-time.Minute), []string{}},
	} {
		if err := c.Conn.Exec(ctx, `
			INSERT INTO vulnerabilities (discovered_at, sbom_id, source_file, purl, vuln_id,
				severity, summary, affected_versions, fixed_version, osv_json, aliases,
				cluster, namespace, project)
			SELECT ?, sbom_id, source_file, purl, ?, 'LOW', 'epss fixture',
				[], '', '{}', ?, '', '', ''
			FROM vulnerabilities FINAL WHERE toString(sbom_id) = ? AND vuln_id = ?`,
			row.at, row.id, row.aliases, f.sbomID, f.goID); err != nil {
			t.Fatal(err)
		}
	}
	old := &epss.Snapshot{ModelVersion: "fx-old", Date: base.AddDate(0, 0, -35),
		Scores: []epss.Score{{CVEID: f.cveID, Score: 0.9, Percentile: 0.99}}}
	newest := &epss.Snapshot{ModelVersion: "fx-new", Date: base,
		Scores: []epss.Score{
			{CVEID: f.cveID, Score: 0.25, Percentile: 0.75},
			{CVEID: direct, Score: 0.05, Percentile: 0.4},
			{CVEID: multiHigh, Score: 0.15, Percentile: 0.6},
			{CVEID: multiLow, Score: 0.01, Percentile: 0.1},
			{CVEID: staleOld, Score: 0.95, Percentile: 0.999},
		}}
	for _, s := range []*epss.Snapshot{old, newest} {
		if err := c.InsertEPSSScores(ctx, s); err != nil {
			t.Fatal(err)
		}
	}

	latest, scores, err := c.LatestEPSSDay(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !latest.Equal(base) || scores != len(newest.Scores) {
		t.Fatalf("latest day = %v with %d scores, want %v with %d", latest, scores, base, len(newest.Scores))
	}

	// check wants the findings in order: first the vuln ids, then their
	// scores and percentiles from the newest day, or no score.
	type want struct {
		id         string
		score, pct float32
		unscored   bool
	}
	byEPSS := []want{{f.goID, 0.25, 0.75, false}, {multi, 0.15, 0.6, false}, {direct, 0.05, 0.4, false}, {id: stale, unscored: true}}
	byDefault := []want{byEPSS[2], byEPSS[0], byEPSS[1], byEPSS[3]}
	check := func(where string, items []dto.VulnerabilityListItem, wants []want) {
		t.Helper()
		if len(items) != len(wants) {
			t.Fatalf("%s: %d findings, want %d: %+v", where, len(items), len(wants), items)
		}
		for i, w := range wants {
			it := items[i]
			if it.VulnID != w.id {
				t.Errorf("%s: finding %d is %s, want %s", where, i, it.VulnID, w.id)
				continue
			}
			if w.unscored {
				if it.EPSSScore != nil {
					t.Errorf("%s: %s has EPSS score %v, want none", where, w.id, *it.EPSSScore)
				}
				continue
			}
			if it.EPSSScore == nil || it.EPSSPercentile == nil {
				t.Errorf("%s: %s has no EPSS score, want %v / %v", where, w.id, w.score, w.pct)
				continue
			}
			if *it.EPSSScore != w.score || *it.EPSSPercentile != w.pct || it.EPSSDate != base.Format(time.DateOnly) || it.EPSSModelVersion != "fx-new" {
				t.Errorf("%s: %s epss %v / %v on %q by %q, want the newest day's %v / %v by fx-new",
					where, w.id, *it.EPSSScore, *it.EPSSPercentile, it.EPSSDate, it.EPSSModelVersion, w.score, w.pct)
			}
		}
	}
	page := func(sort string) []dto.VulnerabilityListItem {
		t.Helper()
		p, err := c.QueryVulnerabilities(ctx, 1, 50, "", VulnFilter{Projects: []string{f.project}, Sort: sort})
		if err != nil {
			t.Fatal(err)
		}
		if p.Total != uint64(len(byEPSS)) {
			t.Errorf("listing sorted by %q: total %d, want %d", sort, p.Total, len(byEPSS))
		}
		return p.Data
	}
	stream := func(sort string) []dto.VulnerabilityListItem {
		t.Helper()
		cur, err := c.StreamVulnerabilities(ctx, "", VulnFilter{Projects: []string{f.project}, Sort: sort})
		if err != nil {
			t.Fatal(err)
		}
		defer cur.Close()
		var out []dto.VulnerabilityListItem
		for cur.Next() {
			out = append(out, cur.Item())
		}
		if err := cur.Err(); err != nil {
			t.Fatal(err)
		}
		return out
	}
	listings := map[string]func(sort string) []dto.VulnerabilityListItem{
		"sbom listing": func(sort string) []dto.VulnerabilityListItem {
			t.Helper()
			v, err := c.QuerySBOMVulnerabilitiesWithOptions(ctx, f.sbomID, "", "", "", VulnListOptions{Sort: sort})
			if err != nil {
				t.Fatal(err)
			}
			return v
		},
		"project listing": func(sort string) []dto.VulnerabilityListItem {
			t.Helper()
			v, err := c.QueryProjectVulnerabilitiesWithOptions(ctx, f.project, "", VulnListOptions{Sort: sort})
			if err != nil {
				t.Fatal(err)
			}
			return v
		},
		"instance listing": page,
		"export stream":    stream,
		// More scored CVEs than the export preloads: it looks them up per batch.
		"export stream, per-batch lookup": func(sort string) []dto.VulnerabilityListItem {
			t.Helper()
			defer func(max int) { epssPreloadMax = max }(epssPreloadMax)
			epssPreloadMax = 0
			if s, err := c.preloadEPSSScores(ctx); err != nil || s != nil {
				t.Fatalf("preload over the cap = %d scores, %v; want nil", len(s), err)
			}
			return stream(sort)
		},
	}
	for where, list := range listings {
		check(where+" (default order)", list(""), byDefault)
		check(where+" (sorted by epss)", list("epss_score"), byEPSS)
	}

	// With a status filter the paged listing counts its rows with the sorted
	// query, so the count needs the sort table as well. Every finding has
	// exactly one status, and within one the EPSS order holds.
	rank := map[string]int{}
	for i, w := range byEPSS {
		rank[w.id] = i
	}
	var counted uint64
	for _, status := range []string{"open", "in_progress", "mitigated", "fixed", "not_affected", "overdue"} {
		p, err := c.QueryVulnerabilities(ctx, 1, 50, "", VulnFilter{Projects: []string{f.project}, Status: status, Sort: "epss_score"})
		if err != nil {
			t.Fatalf("status %s sorted by epss: %v", status, err)
		}
		if p.Total != uint64(len(p.Data)) {
			t.Errorf("status %s sorted by epss: total %d, %d rows", status, p.Total, len(p.Data))
		}
		for i := 1; i < len(p.Data); i++ {
			if rank[p.Data[i-1].VulnID] > rank[p.Data[i].VulnID] {
				t.Errorf("status %s sorted by epss: %s before %s", status, p.Data[i-1].VulnID, p.Data[i].VulnID)
			}
		}
		counted += p.Total
	}
	if counted != uint64(len(byEPSS)) {
		t.Errorf("status filters sorted by epss: %d findings in all, want %d", counted, len(byEPSS))
	}

	// 30 days kept counted from the newest day: the 35-day-old one goes.
	if err := c.PruneEPSSScores(ctx, base.AddDate(0, 0, -(epss.KeepDays-1))); err != nil {
		t.Fatal(err)
	}
	var left uint64
	if err := c.Conn.QueryRow(ctx, `SELECT count() FROM epss_scores WHERE cve_id = ?`, f.cveID).Scan(&left); err != nil {
		t.Fatal(err)
	}
	if left != 1 {
		t.Errorf("%d rows left for %s after pruning, want only the newest day", left, f.cveID)
	}
}

// Sync outcomes recorded in epss_sync_status come back from
// QueryEPSSStatus, the newest attempt deciding the state.
func TestEPSSSyncStatusSeeded(t *testing.T) {
	c := testClient(t)
	ctx := context.Background()

	// Attempts far in the future so they are the newest ones even next to
	// real refresher runs, and are removed again afterwards.
	base := time.Date(2090, 1, 1, 0, 0, 0, 0, time.UTC).Add(time.Duration(rand.Intn(1_000_000)) * time.Minute)
	t.Cleanup(func() {
		_ = c.Conn.Exec(ctx, "ALTER TABLE epss_sync_status DELETE WHERE last_attempt_at >= ? SETTINGS mutations_sync = 1", base)
	})

	if err := c.RecordEPSSSync(ctx, epss.Attempt{Status: epss.StatusLoaded, At: base}); err != nil {
		t.Fatal(err)
	}
	if err := c.RecordEPSSSync(ctx, epss.Attempt{Status: epss.StatusFailed, At: base.Add(time.Hour), Error: "fetch: index download: HTTP 503"}); err != nil {
		t.Fatal(err)
	}
	st, err := c.QueryEPSSStatus(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if st.State != "sync_failed" || st.LastResult != epss.StatusFailed || st.LastError != "fetch: index download: HTTP 503" ||
		st.LastAttemptAt != base.Add(time.Hour).Format(time.RFC3339) || st.LastSuccessAt != base.Format(time.RFC3339) {
		t.Errorf("status after a failure = %+v", st)
	}

	// The next success clears the error; the older failure stays history.
	if err := c.RecordEPSSSync(ctx, epss.Attempt{Status: epss.StatusUnchanged, At: base.Add(2 * time.Hour)}); err != nil {
		t.Fatal(err)
	}
	st, err = c.QueryEPSSStatus(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if st.LastResult != epss.StatusUnchanged || st.LastError != "" || st.LastSuccessAt != base.Add(2*time.Hour).Format(time.RFC3339) {
		t.Errorf("status after recovering = %+v", st)
	}
}
