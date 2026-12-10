package clickhouse

import (
	"strings"
	"testing"
	"time"

	"github.com/seebom-labs/bomhort/backend/internal/epss"

	"github.com/seebom-labs/bomhort/backend/pkg/dto"
)

func TestAttachEPSSMatchesVulnIDAndAliases(t *testing.T) {
	scores := map[string]epssScore{
		"CVE-2024-0001": {Score: 0.2, Percentile: 0.9, Date: "2026-12-09"},
		"CVE-2024-0002": {Score: 0.7, Percentile: 0.99, Date: "2026-12-09", ModelVersion: "v2026.06.15"},
		"CVE-2024-0003": {Score: 0, Percentile: 0.01, Date: "2026-12-09"},
	}
	stale := float32(0.5)
	items := []dto.VulnerabilityListItem{
		{VulnID: "CVE-2024-0001"},
		// Stored under its GO id: matched through the alias; of two scored
		// CVEs the higher score wins.
		{VulnID: "GO-2024-1", Aliases: []string{"GHSA-a", "cve-2024-0001", "CVE-2024-0002"}},
		{VulnID: "CVE-2024-0003"},
		// Unscored: the fields stay empty, even when they were set before.
		{VulnID: "GHSA-unscored", EPSSScore: &stale, EPSSDate: "2026-01-01", EPSSModelVersion: "v1"},
	}
	attachEPSS(items, scores)

	check := func(i int, score, pct float32) {
		t.Helper()
		it := items[i]
		if it.EPSSScore == nil || it.EPSSPercentile == nil || *it.EPSSScore != score || *it.EPSSPercentile != pct || it.EPSSDate != "2026-12-09" {
			t.Errorf("item %d: score %v pct %v date %q, want %v %v", i, it.EPSSScore, it.EPSSPercentile, it.EPSSDate, score, pct)
		}
	}
	check(0, 0.2, 0.9)
	check(1, 0.7, 0.99)
	if items[1].EPSSModelVersion != "v2026.06.15" {
		t.Errorf("model version = %q, want the winning score's", items[1].EPSSModelVersion)
	}
	check(2, 0, 0.01)
	if it := items[3]; it.EPSSScore != nil || it.EPSSPercentile != nil || it.EPSSDate != "" || it.EPSSModelVersion != "" {
		t.Errorf("unscored finding carries EPSS: %+v", it)
	}
}

func TestSortByEPSSKeepsQueryOrderForTies(t *testing.T) {
	f := func(v float32) *float32 { return &v }
	items := []dto.VulnerabilityListItem{
		{VulnID: "unscored-1"},
		{VulnID: "low", EPSSScore: f(0.01)},
		{VulnID: "zero", EPSSScore: f(0)},
		{VulnID: "high-1", EPSSScore: f(0.9)},
		{VulnID: "unscored-2"},
		{VulnID: "high-2", EPSSScore: f(0.9)},
	}
	sortByEPSS(items)
	var got []string
	for _, it := range items {
		got = append(got, it.VulnID)
	}
	if want := "high-1 high-2 low zero unscored-1 unscored-2"; strings.Join(got, " ") != want {
		t.Errorf("order = %v, want %s", got, want)
	}
}

func TestVulnerabilityListSQLSortedByEPSS(t *testing.T) {
	sql := vulnerabilityListSQLSorted("", "epss_score")
	if !strings.Contains(sql, "ORDER BY ep.epss_score DESC, v.severity ASC, if(" + kevPredicateFor("v") + ", 0, 1) ASC, v.discovered_at DESC") {
		t.Errorf("epss_score ORDER BY unexpected:\n%s", sql)
	}
	if !strings.Contains(sql, "LEFT JOIN "+epssByVulnID+" AS ep ON ep.vuln_id = v.vuln_id") {
		t.Errorf("epss join missing:\n%s", sql)
	}
	// Other orderings do not pay for the join.
	for _, sortBy := range []string{"", "cvss_score"} {
		if strings.Contains(vulnerabilityListSQLSorted("", sortBy), "epss_scores") {
			t.Errorf("sort %q joins epss_scores", sortBy)
		}
	}
}

func TestEPSSStatus(t *testing.T) {
	at := func(h int) time.Time { return time.Date(2026, 12, 10, h, 0, 0, 0, time.UTC) }
	stored := storedEPSSDay{Date: time.Date(2026, 12, 9, 0, 0, 0, 0, time.UTC), ModelVersion: "v2026.06.15", Count: 423977}
	loaded := epss.Attempt{Status: epss.StatusLoaded, At: at(1)}
	unchanged := epss.Attempt{Status: epss.StatusUnchanged, At: at(2)}
	failed := epss.Attempt{Status: epss.StatusFailed, At: at(3), Error: "fetch: index download: HTTP 503"}
	skipped := epss.Attempt{Status: epss.StatusSkipped, At: at(4)}

	cases := []struct {
		name     string
		attempts []epss.Attempt
		day      storedEPSSDay
		want     string // state|last_result|last_attempt|last_success|last_error
	}{
		{"never synced", nil, storedEPSSDay{}, "missing||||"},
		{"loaded", []epss.Attempt{loaded}, stored, "ok|loaded|01|01|"},
		{"same day again", []epss.Attempt{loaded, unchanged}, stored, "ok|unchanged|02|02|"},
		// A failure keeps the stored day served, and says so.
		{"failed after loading", []epss.Attempt{failed, loaded}, stored, "sync_failed|failed|03|01|fetch: index download: HTTP 503"},
		{"failed, nothing stored", []epss.Attempt{failed}, storedEPSSDay{}, "sync_failed|failed|03||fetch: index download: HTTP 503"},
		// An older failure is history, not the current error.
		{"recovered", []epss.Attempt{failed, {Status: epss.StatusLoaded, At: at(5)}}, stored, "ok|loaded|05|05|"},
		{"disabled", []epss.Attempt{loaded, failed, skipped}, stored, "disabled|skipped|04|01|"},
	}
	hour := func(s string) string {
		if s == "" {
			return ""
		}
		return s[11:13]
	}
	for _, c := range cases {
		got := epssStatus(c.attempts, c.day)
		line := strings.Join([]string{got.State, got.LastResult, hour(got.LastAttemptAt), hour(got.LastSuccessAt), got.LastError}, "|")
		if line != c.want {
			t.Errorf("%s: got %s, want %s", c.name, line, c.want)
		}
		if c.day.Count > 0 && (got.ScoreDate != "2026-12-09" || got.ModelVersion != "v2026.06.15" || got.ScoreCount != 423977) {
			t.Errorf("%s: stored day = %s %s %d", c.name, got.ScoreDate, got.ModelVersion, got.ScoreCount)
		}
		if c.day.Count == 0 && (got.ScoreDate != "" || got.ModelVersion != "" || got.ScoreCount != 0) {
			t.Errorf("%s: stored day reported without scores: %+v", c.name, got)
		}
	}
}
