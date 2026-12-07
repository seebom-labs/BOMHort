package clickhouse

import (
	"go/ast"
	"go/parser"
	"go/token"
	"slices"
	"strconv"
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

// TestCVSSBackfillQueryCoversAllInsertColumns ensures
// QueryVulnerabilitiesNeedingCVSSBackfillPage selects the exact 27 columns
// (including reachability evidence, advisory metadata, and ownership) that
// InsertVulnerabilities writes, so re-inserting backfilled rows never drops a
// column.
func TestCVSSBackfillQueryCoversAllInsertColumns(t *testing.T) {
	fset := token.NewFileSet()

	insertFile, err := parser.ParseFile(fset, "insert.go", nil, 0)
	if err != nil {
		t.Fatalf("parse insert.go: %v", err)
	}
	var insertCols []string
	ast.Inspect(insertFile, func(n ast.Node) bool {
		fn, ok := n.(*ast.FuncDecl)
		if !ok || fn.Name.Name != "InsertVulnerabilities" {
			return true
		}
		ast.Inspect(fn.Body, func(inner ast.Node) bool {
			lit, ok := inner.(*ast.BasicLit)
			if !ok || lit.Kind != token.STRING {
				return true
			}
			sql, err := strconv.Unquote(lit.Value)
			if err != nil || !strings.Contains(sql, "INSERT INTO vulnerabilities") {
				return true
			}
			open := strings.IndexByte(sql, '(')
			close := strings.LastIndexByte(sql, ')')
			for _, part := range strings.Split(sql[open+1:close], ",") {
				if col := strings.TrimSpace(part); col != "" {
					insertCols = append(insertCols, col)
				}
			}
			return false
		})
		return false
	})
	if len(insertCols) == 0 {
		t.Fatal("failed to extract INSERT INTO vulnerabilities columns from insert.go")
	}

	refreshFile, err := parser.ParseFile(fset, "queries_refresh.go", nil, 0)
	if err != nil {
		t.Fatalf("parse queries_refresh.go: %v", err)
	}
	var selectCols []string
	ast.Inspect(refreshFile, func(n ast.Node) bool {
		fn, ok := n.(*ast.FuncDecl)
		if !ok || fn.Name.Name != "QueryVulnerabilitiesNeedingCVSSBackfillPage" {
			return true
		}
		ast.Inspect(fn.Body, func(inner ast.Node) bool {
			lit, ok := inner.(*ast.BasicLit)
			if !ok || lit.Kind != token.STRING {
				return true
			}
			sql, err := strconv.Unquote(lit.Value)
			if err != nil || !strings.Contains(sql, "FROM vulnerabilities FINAL") {
				return true
			}
			upper := strings.ToUpper(sql)
			selIdx := strings.Index(upper, "SELECT") + len("SELECT")
			fromIdx := strings.Index(upper, "FROM VULNERABILITIES")
			for _, part := range strings.Split(sql[selIdx:fromIdx], ",") {
				if col := strings.TrimSpace(part); col != "" {
					selectCols = append(selectCols, col)
				}
			}
			return false
		})
		return false
	})
	if !slices.Equal(selectCols, insertCols) {
		t.Fatalf("backfill SELECT columns != InsertVulnerabilities columns:\nselect: %v\ninsert: %v", selectCols, insertCols)
	}
	for _, mustHave := range []string{"reachability", "evidence_source", "evidence_ref", "evidence_at"} {
		if !slices.Contains(selectCols, mustHave) {
			t.Errorf("backfill SELECT missing %q", mustHave)
		}
	}
}
