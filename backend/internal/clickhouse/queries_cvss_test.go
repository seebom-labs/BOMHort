package clickhouse

import (
	"strings"
	"testing"
)

func TestVulnWhereMinCVSS(t *testing.T) {
	min := float32(7.0)
	where, args := vulnWhere("direct", VulnFilter{MinCVSS: &min})
	if !strings.Contains(where, "dependency_depth = 1") || !strings.Contains(where, "cvss_score >= ?") {
		t.Fatalf("where = %q, want dependency_depth = 1 and cvss_score >= ?", where)
	}
	if len(args) != 1 || args[0] != float32(7.0) {
		t.Fatalf("args = %+v, want [float32(7.0)]", args)
	}
}

func TestVulnerabilityListSQLSorted(t *testing.T) {
	defaultSQL := vulnerabilityListSQLSorted("", "")
	if !strings.Contains(defaultSQL, "ORDER BY v.severity ASC, v.discovered_at DESC") {
		t.Errorf("default ORDER BY unexpected:\n%s", defaultSQL)
	}
	if !strings.Contains(defaultSQL, "v.cvss_score, v.cvss_vector, v.cvss_version") {
		t.Errorf("SELECT missing cvss columns")
	}

	cvssSQL := vulnerabilityListSQLSorted("", "cvss_score")
	if !strings.Contains(cvssSQL, "ORDER BY v.cvss_score DESC, v.severity ASC, v.discovered_at DESC") {
		t.Errorf("cvss_score ORDER BY unexpected:\n%s", cvssSQL)
	}
}

func TestSBOMVulnerabilitiesQueryCVSSOptions(t *testing.T) {
	min := float32(7.5)
	sql, args := sbomVulnerabilitiesQuery("sbom-1", "direct", "reachable", "CWE-79", VulnListOptions{
		MinCVSS: &min,
		Sort:    "cvss_score",
	})
	if !strings.Contains(sql, "AND v.cvss_score >= ?") {
		t.Errorf("per-SBOM SQL missing min_cvss predicate:\n%s", sql)
	}
	if !strings.Contains(sql, "ORDER BY v.cvss_score DESC, v.severity ASC, v.discovered_at DESC") {
		t.Errorf("per-SBOM SQL missing cvss_score ORDER BY:\n%s", sql)
	}
	if got := args[len(args)-1]; got != float32(7.5) {
		t.Errorf("last arg = %v, want float32(7.5) (args=%+v)", got, args)
	}
}

func TestProjectVulnerabilitiesQueryCVSSOptions(t *testing.T) {
	min := float32(8.0)
	sql, args := projectVulnerabilitiesQuery("proj-a", "direct", VulnListOptions{
		MinCVSS: &min,
		Sort:    "cvss_score",
	})
	if !strings.Contains(sql, "WHERE f.cvss_score >= ?") {
		t.Errorf("per-project SQL missing min_cvss predicate:\n%s", sql)
	}
	if !strings.Contains(sql, "ORDER BY f.cvss_score DESC, multiIf(") {
		t.Errorf("per-project SQL missing cvss_score ORDER BY:\n%s", sql)
	}
	if len(args) != 2 || args[0] != "proj-a" || args[1] != float32(8.0) {
		t.Errorf("args = %+v, want [\"proj-a\", float32(8.0)]", args)
	}
}
