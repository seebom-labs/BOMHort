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

	expr, args := remediationStatusSQL(p, "v.discovered_at", "v.severity", "vx.status", "vx.action", "v.advisory_status")
	wantArgs := []any{[]string{"not_affected", "fixed"}, []string{"not_affected", "fixed"}, []string{}, 7, 14, 60, 120, 10}
	if !reflect.DeepEqual(args, wantArgs) {
		t.Fatalf("args = %#v, want %#v", args, wantArgs)
	}
	for _, needle := range []string{
		"has(?, lower(vx.status))",
		"lower(vx.status) = 'under_investigation', 'in_progress'",
		"lower(vx.status) = 'affected' AND trimBoth(vx.action) != '', 'in_progress'",
		"lower(v.advisory_status) = 'pending_upstream_fix', 'pending_upstream_fix'",
		"lower(v.advisory_status) = 'fix_not_planned', 'fix_not_planned'",
		"if(lower(vx.status) = 'under_investigation' OR (trimBoth(lower(vx.status)) = '' AND lower(v.advisory_status) = 'under_investigation'), ?, 0)",
	} {
		if !strings.Contains(expr, needle) {
			t.Errorf("remediationStatusSQL missing %q:\n%s", needle, expr)
		}
	}

	// Nil pause list must bind an empty slice (not nil) so ClickHouse receives Array(String).
	p.PausedByVEXStatus = nil
	p.PausedByAdvisoryStatus = nil
	_, argsEmpty := remediationStatusSQL(p, "d", "s", "v", "a", "adv")
	if slice, ok := argsEmpty[0].([]string); !ok || slice == nil || len(slice) != 0 {
		t.Errorf("paused arg for nil slice = %#v, want non-nil empty []string", argsEmpty[0])
	}
	if slice, ok := argsEmpty[2].([]string); !ok || slice == nil || len(slice) != 0 {
		t.Errorf("pausedAdv arg for nil slice = %#v, want non-nil empty []string", argsEmpty[2])
	}
}
