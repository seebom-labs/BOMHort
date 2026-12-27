package clickhouse

import (
	"context"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	ch "github.com/ClickHouse/clickhouse-go/v2"
	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"
	"github.com/google/uuid"

	"github.com/seebom-labs/bomhort/backend/pkg/models"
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
	if !strings.Contains(defaultSQL, "ORDER BY (v.finding_kind = 'malicious') DESC, v.severity ASC, if(") || !strings.Contains(defaultSQL, "v.discovered_at DESC") {
		t.Errorf("default ORDER BY unexpected:\n%s", defaultSQL)
	}
	if !strings.Contains(defaultSQL, "v.cvss_score, v.cvss_vector, v.cvss_version") {
		t.Errorf("SELECT missing cvss columns")
	}

	cvssSQL := vulnerabilityListSQLSorted("", "cvss_score")
	if !strings.Contains(cvssSQL, "ORDER BY v.cvss_score DESC, v.severity ASC, if(") {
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
	if !strings.Contains(sql, "ORDER BY v.cvss_score DESC, v.severity ASC, if(") {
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

func extractSelectCols(sql string) []string {
	upper := strings.ToUpper(sql)
	selIdx := strings.Index(upper, "SELECT") + len("SELECT")
	fromIdx := strings.Index(upper, "FROM VULNERABILITIES")
	var cols []string
	for _, part := range strings.Split(sql[selIdx:fromIdx], ",") {
		if col := strings.TrimSpace(part); col != "" {
			cols = append(cols, col)
		}
	}
	return cols
}

func normalizeSQLWhitespace(sql string) string {
	return strings.Join(strings.Fields(sql), " ")
}

// TestCVSSBackfillQueriesContract verifies the two-phase CVSS backfill SQL:
//  1. QueryCVSSBackfillKeysPage selects ONLY (sbom_id, vuln_id, purl), never
//     touches osv_json, filters on (cvss_score = 0 OR cvss_version = '4.0'),
//     advances with strict `(sbom_id, vuln_id, purl) > (?, ?, ?)` (never `>=`),
//     orders by `sbom_id, vuln_id, purl`, and enforces `LIMIT ?`.
//  2. QueryVulnerabilitiesByKeys selects the exact 27 columns that
//     InsertVulnerabilities writes (preserving reachability evidence, advisory
//     metadata, and ownership) and filters by `(sbom_id, vuln_id, purl) IN (?)`
//     and `osv_json != ”`.
func TestCVSSBackfillQueriesContract(t *testing.T) {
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

	var (
		keySQLs []string
		rowSQLs []string
	)
	ast.Inspect(refreshFile, func(n ast.Node) bool {
		fn, ok := n.(*ast.FuncDecl)
		if !ok {
			return true
		}
		switch fn.Name.Name {
		case "QueryCVSSBackfillKeysPage":
			ast.Inspect(fn.Body, func(inner ast.Node) bool {
				lit, ok := inner.(*ast.BasicLit)
				if !ok || lit.Kind != token.STRING {
					return true
				}
				if sql, err := strconv.Unquote(lit.Value); err == nil && strings.Contains(sql, "FROM vulnerabilities FINAL") {
					keySQLs = append(keySQLs, sql)
				}
				return true
			})
		case "QueryVulnerabilitiesByKeys":
			ast.Inspect(fn.Body, func(inner ast.Node) bool {
				lit, ok := inner.(*ast.BasicLit)
				if !ok || lit.Kind != token.STRING {
					return true
				}
				if sql, err := strconv.Unquote(lit.Value); err == nil && strings.Contains(sql, "FROM vulnerabilities FINAL") {
					rowSQLs = append(rowSQLs, sql)
				}
				return true
			})
		}
		return false
	})

	if len(keySQLs) != 2 {
		t.Fatalf("expected 2 SQL queries (initial + cursor) in QueryCVSSBackfillKeysPage, got %d", len(keySQLs))
	}
	wantKeyCols := []string{"sbom_id", "vuln_id", "purl"}
	sawStrictCursor := false
	for i, raw := range keySQLs {
		norm := normalizeSQLWhitespace(raw)
		if strings.Contains(strings.ToLower(norm), "osv_json") {
			t.Errorf("QueryCVSSBackfillKeysPage SQL[%d] MUST NOT touch osv_json:\n%s", i, raw)
		}
		if gotCols := extractSelectCols(raw); !slices.Equal(gotCols, wantKeyCols) {
			t.Errorf("QueryCVSSBackfillKeysPage SQL[%d] columns = %v, want %v", i, gotCols, wantKeyCols)
		}
		if !strings.Contains(norm, "cvss_score = 0 OR cvss_version = '4.0'") {
			t.Errorf("QueryCVSSBackfillKeysPage SQL[%d] missing `(cvss_score = 0 OR cvss_version = '4.0')`:\n%s", i, raw)
		}
		if !strings.Contains(norm, "ORDER BY sbom_id, vuln_id, purl") {
			t.Errorf("QueryCVSSBackfillKeysPage SQL[%d] missing `ORDER BY sbom_id, vuln_id, purl`:\n%s", i, raw)
		}
		if !strings.Contains(norm, "LIMIT ?") {
			t.Errorf("QueryCVSSBackfillKeysPage SQL[%d] missing `LIMIT ?`:\n%s", i, raw)
		}
		if strings.Contains(norm, "(sbom_id, vuln_id, purl) >=") {
			t.Errorf("QueryCVSSBackfillKeysPage SQL[%d] uses >= instead of strict >:\n%s", i, raw)
		}
		if strings.Contains(norm, "AND (sbom_id, vuln_id, purl) > (?, ?, ?)") {
			sawStrictCursor = true
		}
	}
	if !sawStrictCursor {
		t.Errorf("QueryCVSSBackfillKeysPage missing `AND (sbom_id, vuln_id, purl) > (?, ?, ?)` cursor branch")
	}

	if len(rowSQLs) != 1 {
		t.Fatalf("expected 1 SQL query in QueryVulnerabilitiesByKeys, got %d", len(rowSQLs))
	}
	selectCols := extractSelectCols(rowSQLs[0])
	if !slices.Equal(selectCols, insertCols) {
		t.Fatalf("QueryVulnerabilitiesByKeys SELECT columns != InsertVulnerabilities columns:\nselect: %v\ninsert: %v", selectCols, insertCols)
	}
	for _, mustHave := range []string{"reachability", "evidence_source", "evidence_ref", "evidence_at"} {
		if !slices.Contains(selectCols, mustHave) {
			t.Errorf("QueryVulnerabilitiesByKeys SELECT missing %q", mustHave)
		}
	}
	rowNorm := normalizeSQLWhitespace(rowSQLs[0])
	if !strings.Contains(rowNorm, "WHERE (sbom_id, vuln_id, purl) IN (?)") || strings.Contains(rowNorm, "osv_json != ''") {
		t.Errorf("QueryVulnerabilitiesByKeys unexpected WHERE clause:\n%s", rowSQLs[0])
	}
}

type fakeVulnByKeysRows struct {
	driver.Rows
	rows []models.Vulnerability
	idx  int
}

func (r *fakeVulnByKeysRows) Next() bool {
	if r.idx >= len(r.rows) {
		return false
	}
	r.idx++
	return true
}

func (r *fakeVulnByKeysRows) Scan(dest ...any) error {
	if len(dest) != 28 {
		return fmt.Errorf("unexpected scan arg count %d, want 28", len(dest))
	}
	v := r.rows[r.idx-1]
	*dest[0].(*time.Time) = v.DiscoveredAt
	*dest[1].(*uuid.UUID) = v.SBOMID
	*dest[2].(*string) = v.SourceFile
	*dest[3].(*string) = v.PURL
	*dest[4].(*string) = v.VulnID
	*dest[5].(*string) = v.Severity
	*dest[6].(*float32) = v.CVSSScore
	*dest[7].(*string) = v.CVSSVector
	*dest[8].(*string) = v.CVSSVersion
	*dest[9].(*string) = v.Summary
	*dest[10].(*[]string) = v.AffectedVersions
	*dest[11].(*string) = v.FixedVersion
	*dest[12].(*string) = v.OSVJSON
	*dest[13].(*[]string) = v.Aliases
	*dest[14].(*[]string) = v.CWEIDs
	*dest[15].(*uint16) = v.DependencyDepth
	*dest[16].(*string) = v.FindingKind
	*dest[17].(*string) = v.AdvisorySource
	*dest[18].(*string) = v.AdvisoryStatus
	*dest[19].(*string) = v.ComponentLocation
	*dest[20].(*string) = v.Cluster
	*dest[21].(*string) = v.Namespace
	*dest[22].(*string) = v.Project
	*dest[23].(*string) = v.ImageDigest
	*dest[24].(*string) = v.Reachability
	*dest[25].(*string) = v.EvidenceSource
	*dest[26].(*string) = v.EvidenceRef
	*dest[27].(*time.Time) = v.EvidenceAt
	return nil
}

func (r *fakeVulnByKeysRows) Err() error   { return nil }
func (r *fakeVulnByKeysRows) Close() error { return nil }

type fakeVulnByKeysConn struct {
	driver.Conn
	stored     map[string]models.Vulnerability
	batchSizes []int
	maxBytes   int
}

func (c *fakeVulnByKeysConn) Query(_ context.Context, _ string, args ...any) (driver.Rows, error) {
	if len(args) != 1 {
		return nil, fmt.Errorf("expected 1 tuple arg, got %d", len(args))
	}
	tuples, ok := args[0].([]ch.GroupSet)
	if !ok {
		return nil, fmt.Errorf("expected []clickhouse.GroupSet, got %T", args[0])
	}
	c.batchSizes = append(c.batchSizes, len(tuples))

	estBytes := 0
	var matched []models.Vulnerability
	for _, gs := range tuples {
		id := gs.Value[0].(uuid.UUID)
		vulnID := gs.Value[1].(string)
		purl := gs.Value[2].(string)
		estBytes += 56 + len(vulnID)*2 + len(purl)*2
		if v, ok := c.stored[id.String()+"\x00"+vulnID+"\x00"+purl]; ok && v.OSVJSON != "" {
			matched = append(matched, v)
		}
	}
	if len(tuples) > 1 && c.maxBytes > 0 && estBytes > c.maxBytes {
		return nil, fmt.Errorf("batch of %d keys estimated at %d bytes exceeds limit %d", len(tuples), estBytes, c.maxBytes)
	}
	return &fakeVulnByKeysRows{rows: matched}, nil
}

func TestQueryVulnerabilitiesByKeysSplitsLongPURLBatches(t *testing.T) {
	sbomID := uuid.New()
	const numKeys = 8
	// Each PURL is ~40 KB -> worst-case rowBytes ~80 KB -> 2 keys per batch
	// (~160 KB <= 180 KiB), splitting 8 keys into 4 batches.
	stored := make(map[string]models.Vulnerability, numKeys)
	keys := make([]CVSSBackfillKey, numKeys)
	wantIDs := make([]string, numKeys)
	for i := range numKeys {
		vulnID := fmt.Sprintf("GHSA-long-%02d", i)
		purl := fmt.Sprintf("pkg:golang/example.com/%s-%02d'\\@v1.0.0", strings.Repeat("a", 40000), i)
		keys[i] = CVSSBackfillKey{SBOMID: sbomID, VulnID: vulnID, PURL: purl}
		wantIDs[i] = vulnID
		stored[sbomID.String()+"\x00"+vulnID+"\x00"+purl] = models.Vulnerability{
			SBOMID:  sbomID,
			VulnID:  vulnID,
			PURL:    purl,
			OSVJSON: `{"id":"` + vulnID + `"}`,
		}
	}

	conn := &fakeVulnByKeysConn{
		stored:   stored,
		maxBytes: maxCVSSKeyBatchSQLBytes,
	}
	client := &Client{Conn: conn}

	got, err := client.QueryVulnerabilitiesByKeys(context.Background(), keys)
	if err != nil {
		t.Fatalf("QueryVulnerabilitiesByKeys: %v", err)
	}
	if !slices.Equal(conn.batchSizes, []int{2, 2, 2, 2}) {
		t.Fatalf("batch sizes = %v, want [2 2 2 2] (must split at maxCVSSKeyBatchSQLBytes and fetch all batches)", conn.batchSizes)
	}
	if len(got) != numKeys {
		t.Fatalf("returned %d rows, want %d", len(got), numKeys)
	}
	gotIDs := make([]string, len(got))
	for i, v := range got {
		gotIDs[i] = v.VulnID
		if v.PURL != keys[i].PURL {
			t.Errorf("row %d PURL mismatch (len %d != %d)", i, len(v.PURL), len(keys[i].PURL))
		}
	}
	if !slices.Equal(gotIDs, wantIDs) {
		t.Errorf("returned vuln IDs = %v, want %v", gotIDs, wantIDs)
	}

	// A single key larger than maxCVSSKeyBatchSQLBytes must still make forward
	// progress in its own 1-key batch instead of looping forever.
	giantKey := CVSSBackfillKey{
		SBOMID: sbomID,
		VulnID: "GHSA-giant",
		PURL:   "pkg:golang/example.com/" + strings.Repeat("z", maxCVSSKeyBatchSQLBytes),
	}
	giantConn := &fakeVulnByKeysConn{
		stored: map[string]models.Vulnerability{
			sbomID.String() + "\x00" + giantKey.VulnID + "\x00" + giantKey.PURL: {
				SBOMID:  sbomID,
				VulnID:  giantKey.VulnID,
				PURL:    giantKey.PURL,
				OSVJSON: `{"id":"GHSA-giant"}`,
			},
		},
		maxBytes: maxCVSSKeyBatchSQLBytes,
	}
	giantGot, err := (&Client{Conn: giantConn}).QueryVulnerabilitiesByKeys(context.Background(), []CVSSBackfillKey{giantKey})
	if err != nil {
		t.Fatalf("single giant key QueryVulnerabilitiesByKeys: %v", err)
	}
	if len(giantGot) != 1 || !slices.Equal(giantConn.batchSizes, []int{1}) {
		t.Fatalf("single giant key = (%d rows, batches=%v), want (1, [1])", len(giantGot), giantConn.batchSizes)
	}
}
