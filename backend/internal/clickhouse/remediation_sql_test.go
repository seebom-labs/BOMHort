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
