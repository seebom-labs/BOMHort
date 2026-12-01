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
