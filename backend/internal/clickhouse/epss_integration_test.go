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

	f := insertAliasFixture(t, c)
	old := &epss.Snapshot{ModelVersion: "fx-old", Date: base.AddDate(0, 0, -35),
		Scores: []epss.Score{{CVEID: f.cveID, Score: 0.9, Percentile: 0.99}}}
	newest := &epss.Snapshot{ModelVersion: "fx-new", Date: base,
		Scores: []epss.Score{{CVEID: f.cveID, Score: 0.25, Percentile: 0.75}}}
	for _, s := range []*epss.Snapshot{old, newest} {
		if err := c.InsertEPSSScores(ctx, s); err != nil {
			t.Fatal(err)
		}
	}

	latest, err := c.LatestEPSSDate(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !latest.Equal(base) {
		t.Fatalf("latest day = %v, want %v", latest, base)
	}

	check := func(where string, it dto.VulnerabilityListItem) {
		t.Helper()
		if it.EPSSScore == nil || it.EPSSPercentile == nil {
			t.Errorf("%s: no EPSS score, want the newest day's 0.25 / 0.75", where)
			return
		}
		if *it.EPSSScore != 0.25 || *it.EPSSPercentile != 0.75 || it.EPSSDate != base.Format(time.DateOnly) || it.EPSSModelVersion != "fx-new" {
			t.Errorf("%s: epss %v / %v on %q by %q, want the newest day's 0.25 / 0.75 by fx-new",
				where, *it.EPSSScore, *it.EPSSPercentile, it.EPSSDate, it.EPSSModelVersion)
		}
	}
	vulns, err := c.QuerySBOMVulnerabilitiesWithOptions(ctx, f.sbomID, "", "", "", VulnListOptions{Sort: "epss_score"})
	if err != nil {
		t.Fatal(err)
	}
	if len(vulns) != 1 {
		t.Fatalf("sbom listing: %+v", vulns)
	}
	check("sbom listing", vulns[0])

	project, err := c.QueryProjectVulnerabilitiesWithOptions(ctx, f.project, "", VulnListOptions{Sort: "epss_score"})
	if err != nil {
		t.Fatal(err)
	}
	if len(project) != 1 {
		t.Fatalf("project listing: %+v", project)
	}
	check("project listing", project[0])

	page, err := c.QueryVulnerabilities(ctx, 1, 50, "", VulnFilter{Projects: []string{f.project}, Sort: "epss_score"})
	if err != nil {
		t.Fatal(err)
	}
	if page.Total != 1 || len(page.Data) != 1 {
		t.Fatalf("listing sorted by epss: total %d, %+v", page.Total, page.Data)
	}
	check("instance listing", page.Data[0])

	cur, err := c.StreamVulnerabilities(ctx, "", VulnFilter{Projects: []string{f.project}, Sort: "epss_score"})
	if err != nil {
		t.Fatal(err)
	}
	defer cur.Close()
	if !cur.Next() {
		t.Fatalf("stream empty: %v", cur.Err())
	}
	check("export stream", cur.Item())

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
