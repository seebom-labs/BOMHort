package clickhouse

import (
	"strings"
	"testing"

	"github.com/seebom-labs/bomhort/backend/pkg/dto"
)

func TestAttachEPSSMatchesVulnIDAndAliases(t *testing.T) {
	scores := map[string]epssScore{
		"CVE-2024-0001": {Score: 0.2, Percentile: 0.9, Date: "2026-12-09"},
		"CVE-2024-0002": {Score: 0.7, Percentile: 0.99, Date: "2026-12-09"},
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
		{VulnID: "GHSA-unscored", EPSSScore: &stale, EPSSDate: "2026-01-01"},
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
	check(2, 0, 0.01)
	if it := items[3]; it.EPSSScore != nil || it.EPSSPercentile != nil || it.EPSSDate != "" {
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
