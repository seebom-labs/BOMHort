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

	expr, args := remediationStatusSQL(p, "v.discovered_at", "v.severity", "vx.status", "vx.action", "v.vuln_id", "v.aliases")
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
	_, argsEmpty := remediationStatusSQL(p, "d", "s", "v", "a", "id", "aliases")
	if slice, ok := argsEmpty[0].([]string); !ok || slice == nil || len(slice) != 0 {
		t.Errorf("paused arg for nil slice = %#v, want non-nil empty []string", argsEmpty[0])
	}

	p.KEVOverridesSLA = true
	kevExpr, kevArgs := remediationStatusSQL(p, "d", "s", "v", "a", "finding_id", "finding_aliases")
	for _, needle := range []string{"km.kev_map[id]", "arrayConcat([finding_id], finding_aliases)", "toDate('1970-01-01')", "86399"} {
		if !strings.Contains(kevExpr, needle) {
			t.Errorf("KEV status expression missing %q:\n%s", needle, kevExpr)
		}
	}
	if got, want := len(kevArgs), 11; got != want {
		t.Errorf("KEV args length = %d, want %d", got, want)
	}
	if !strings.Contains(kevMapJoinSQL(p), "CROSS JOIN") || strings.Contains(kevMapJoinSQL(remediation.Policy{}), "CROSS JOIN") {
		t.Error("KEV map join must be conditional on the policy flag")
	}
}
