package clickhouse

import (
	"reflect"
	"strings"
	"testing"

	"github.com/seebom-labs/bomhort/backend/internal/remediation"
)

func TestRemediationStatusSQL_ClausesAndBoundArgs(t *testing.T) {
	p := remediation.Policy{
		SLADays: remediation.SLADays{
			Critical: 7,
			High:     14,
			Medium:   60,
			Low:      120,
		},
		ClockStartsAt:               "discovered_at",
		PausedByVEXStatus:           []string{"not_affected", "fixed"},
		UnderInvestigationGraceDays: 10,
	}

	expr, args := remediationStatusSQL(p, "v.discovered_at", "v.severity", "vx.status", "vx.action")
	wantArgs := []any{[]string{"not_affected", "fixed"}, 7, 14, 60, 120, 10}
	if !reflect.DeepEqual(args, wantArgs) {
		t.Fatalf("args = %#v, want %#v", args, wantArgs)
	}
	for _, needle := range []string{
		"has(?, lower(vx.status))",
		"lower(vx.status) = 'under_investigation', 'in_progress'",
		"lower(vx.status) = 'affected' AND trimBoth(vx.action) != '', 'in_progress'",
		"if(lower(vx.status) = 'under_investigation', ?, 0)",
	} {
		if !strings.Contains(expr, needle) {
			t.Errorf("remediationStatusSQL missing %q:\n%s", needle, expr)
		}
	}

	// Nil pause list must bind an empty slice (not nil) so ClickHouse receives Array(String).
	p.PausedByVEXStatus = nil
	_, argsEmpty := remediationStatusSQL(p, "d", "s", "v", "a")
	if slice, ok := argsEmpty[0].([]string); !ok || slice == nil || len(slice) != 0 {
		t.Errorf("paused arg for nil slice = %#v, want non-nil empty []string", argsEmpty[0])
	}

	p.KEVOverridesSLA = true
	kevExpr, kevArgs := remediationStatusSQL(p, "d", "s", "v", "a")
	for _, needle := range []string{"kd.kev_due", "toDate('1970-01-01')", "86399"} {
		if !strings.Contains(kevExpr, needle) {
			t.Errorf("KEV status expression missing %q:\n%s", needle, kevExpr)
		}
	}
	if got, want := len(kevArgs), 11; got != want {
		t.Errorf("KEV args length = %d, want %d", got, want)
	}
	join := kevDueJoinSQL(p, "SELECT sbom_id, vuln_id, purl, aliases FROM vulnerabilities FINAL", "v", "sbom_id", "vuln_id", "purl")
	for _, needle := range []string{"LEFT JOIN", "minIf(k.due_date", "upper(trimBoth(id))", "upper(trimBoth(k.cve_id))", "kd.sbom_id = v.sbom_id"} {
		if !strings.Contains(join, needle) {
			t.Errorf("KEV join missing %q:\n%s", needle, join)
		}
	}
	if kevDueJoinSQL(remediation.Policy{}, "", "v", "vuln_id") != "" || strings.Contains(join, "mapFromArrays") {
		t.Error("KEV deadline join must be conditional and must not build a catalogue map")
	}
}

func TestVulnerabilityStatusListSQLScopesKEVAndSkipsCountSort(t *testing.T) {
	where := " WHERE sbom_id = ?"
	base := vulnerabilityListSQLUnsorted(where)
	statusExpr := "filtered.sla_status"
	policy := remediation.DefaultPolicy()
	countSQL := vulnerabilityStatusListSQL(base, statusExpr, "epss_score", where, policy, false)
	listSQL := vulnerabilityStatusListSQL(base, statusExpr, "epss_score", where, policy, true)

	if got := strings.Count(countSQL, where); got != 2 {
		t.Errorf("scoped base and KEV join appear %d times, want 2:\n%s", got, countSQL)
	}
	if strings.Contains(countSQL, "ORDER BY") || strings.Contains(countSQL, "sort_ep") || strings.Contains(base, " ORDER BY ") {
		t.Errorf("status count must not sort or join EPSS:\n%s", countSQL)
	}
	if !strings.Contains(listSQL, "LEFT JOIN "+epssSortTable+" AS sort_ep") || !strings.Contains(listSQL, "ORDER BY sort_ep.epss_score DESC") {
		t.Errorf("status listing lost EPSS ordering:\n%s", listSQL)
	}

	policy.KEVOverridesSLA = false
	if got := strings.Count(vulnerabilityStatusListSQL(base, statusExpr, "", where, policy, false), where); got != 1 {
		t.Errorf("disabled KEV join repeated scope %d times, want 1", got)
	}
}
