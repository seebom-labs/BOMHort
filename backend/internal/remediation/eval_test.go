package remediation

import (
	"testing"
	"time"

	"github.com/seebom-labs/bomhort/backend/pkg/dto"
)

func TestEvaluate(t *testing.T) {
	p := DefaultPolicy()
	now := time.Date(2026, 10, 20, 12, 0, 0, 0, time.UTC)

	tests := []struct {
		name         string
		severity     string
		vexStatus    string
		actionStmt   string
		discoveredAt time.Time
		wantStatus   string
		wantDueDate  string
		wantDays     *int
	}{
		{
			name:         "open critical within SLA",
			severity:     "CRITICAL",
			discoveredAt: now.AddDate(0, 0, -5),
			wantStatus:   StatusOpen,
			wantDueDate:  "2026-10-29",
			wantDays:     intPtr(9),
		},
		{
			name:         "open critical past due becomes overdue",
			severity:     "CRITICAL",
			discoveredAt: now.AddDate(0, 0, -20),
			wantStatus:   StatusOverdue,
			wantDueDate:  "2026-10-14",
			wantDays:     intPtr(-6),
		},
		{
			name:         "affected without action statement maps to open",
			severity:     "HIGH",
			vexStatus:    "affected",
			actionStmt:   "",
			discoveredAt: now.AddDate(0, 0, -10),
			wantStatus:   StatusOpen,
			wantDueDate:  "2026-11-09",
			wantDays:     intPtr(20),
		},
		{
			name:         "affected with action statement is in_progress",
			severity:     "HIGH",
			vexStatus:    "affected",
			actionStmt:   "Upgrade in next sprint",
			discoveredAt: now.AddDate(0, 0, -10),
			wantStatus:   StatusInProgress,
			wantDueDate:  "2026-11-09",
			wantDays:     intPtr(20),
		},
		{
			name:         "affected with action statement past due becomes overdue",
			severity:     "CRITICAL",
			vexStatus:    "affected",
			actionStmt:   "Waiting for patch",
			discoveredAt: now.AddDate(0, 0, -16),
			wantStatus:   StatusOverdue,
			wantDueDate:  "2026-10-18",
			wantDays:     intPtr(-2),
		},
		{
			name:         "under_investigation adds grace days",
			severity:     "CRITICAL",
			vexStatus:    "under_investigation",
			discoveredAt: now.AddDate(0, 0, -18),
			wantStatus:   StatusInProgress,
			wantDueDate:  "2026-10-23",
			wantDays:     intPtr(3),
		},
		{
			name:         "under_investigation past SLA plus grace is overdue",
			severity:     "CRITICAL",
			vexStatus:    "under_investigation",
			discoveredAt: now.AddDate(0, 0, -25),
			wantStatus:   StatusOverdue,
			wantDueDate:  "2026-10-16",
			wantDays:     intPtr(-4),
		},
		{
			name:         "not_affected pauses clock",
			severity:     "CRITICAL",
			vexStatus:    "not_affected",
			discoveredAt: now.AddDate(0, 0, -60),
			wantStatus:   StatusNotAffected,
			wantDueDate:  "",
			wantDays:     nil,
		},
		{
			name:         "fixed pauses clock",
			severity:     "HIGH",
			vexStatus:    "fixed",
			discoveredAt: now.AddDate(0, 0, -60),
			wantStatus:   StatusFixed,
			wantDueDate:  "",
			wantDays:     nil,
		},
		{
			name:         "zero discoveredAt omits due date",
			severity:     "HIGH",
			discoveredAt: time.Time{},
			wantStatus:   StatusOpen,
			wantDueDate:  "",
			wantDays:     nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := Evaluate(p, tt.severity, tt.vexStatus, tt.actionStmt, tt.discoveredAt, now)
			if got.Status != tt.wantStatus {
				t.Errorf("Status = %q, want %q", got.Status, tt.wantStatus)
			}
			if got.DueDate != tt.wantDueDate {
				t.Errorf("DueDate = %q, want %q", got.DueDate, tt.wantDueDate)
			}
			if (got.DaysRemaining == nil) != (tt.wantDays == nil) {
				t.Fatalf("DaysRemaining = %v, want %v", got.DaysRemaining, tt.wantDays)
			}
			if got.DaysRemaining != nil && *got.DaysRemaining != *tt.wantDays {
				t.Errorf("DaysRemaining = %d, want %d", *got.DaysRemaining, *tt.wantDays)
			}
		})
	}
}

func TestApplyToList(t *testing.T) {
	p := DefaultPolicy()
	now := time.Date(2026, 10, 20, 12, 0, 0, 0, time.UTC)
	items := []dto.VulnerabilityListItem{
		{VulnID: "CVE-1", Severity: "CRITICAL", DiscoveredAt: "2026-10-01T12:00:00Z"},
		{VulnID: "CVE-2", Severity: "HIGH", VEXStatus: "not_affected", DiscoveredAt: "2026-01-01T00:00:00Z"},
	}

	ApplyToList(p, items, now)

	if items[0].SLAStatus != StatusOverdue || items[0].DueDate != "2026-10-15" {
		t.Errorf("items[0] = %+v, want overdue due 2026-10-15", items[0])
	}
	if items[0].DaysRemaining == nil || *items[0].DaysRemaining != -5 {
		t.Errorf("items[0].DaysRemaining = %v, want -5", items[0].DaysRemaining)
	}
	if items[1].SLAStatus != StatusNotAffected || items[1].DueDate != "" || items[1].DaysRemaining != nil {
		t.Errorf("items[1] = %+v, want not_affected with empty due date", items[1])
	}
}

func TestValidStatus(t *testing.T) {
	for _, s := range []string{
		"open", "in_progress", "mitigated", "fixed", "not_affected", "overdue",
		"under_investigation", "pending_upstream_fix", "fix_not_planned", "fixed_in", "patched",
	} {
		if !ValidStatus(s) {
			t.Errorf("ValidStatus(%q) = false, want true", s)
		}
	}
	for _, s := range []string{"", "closed", "OVERDUE", "unknown"} {
		if ValidStatus(s) {
			t.Errorf("ValidStatus(%q) = true, want false", s)
		}
	}
}

func TestEvaluateWithAdvisory(t *testing.T) {
	p := DefaultPolicy()
	now := time.Date(2026, 10, 20, 12, 0, 0, 0, time.UTC)
	discoveredPast := time.Date(2026, 9, 1, 12, 0, 0, 0, time.UTC)
	discoveredRecent := time.Date(2026, 10, 15, 12, 0, 0, 0, time.UTC)

	t.Run("pending_upstream_fix_within_SLA_when_unpaused", func(t *testing.T) {
		res := EvaluateWithAdvisory(p, "CRITICAL", "", "", "pending_upstream_fix", discoveredRecent, now)
		if res.Status != StatusPendingUpstreamFix || res.DueDate != "2026-10-29" {
			t.Fatalf("got %+v, want pending_upstream_fix due 2026-10-29", res)
		}
	})

	t.Run("pending_upstream_fix_overdue_when_unpaused", func(t *testing.T) {
		res := EvaluateWithAdvisory(p, "CRITICAL", "", "", "pending_upstream_fix", discoveredPast, now)
		if res.Status != StatusOverdue {
			t.Fatalf("got status %q, want overdue", res.Status)
		}
	})

	t.Run("pending_upstream_fix_paused_when_policy_enables", func(t *testing.T) {
		pausedPolicy := p
		pausedPolicy.PausedByAdvisoryStatus = []string{"pending_upstream_fix"}
		res := EvaluateWithAdvisory(pausedPolicy, "CRITICAL", "", "", "pending_upstream_fix", discoveredPast, now)
		if res.Status != StatusPendingUpstreamFix || res.DueDate != "" || res.DaysRemaining != nil {
			t.Fatalf("got %+v, want paused pending_upstream_fix", res)
		}
	})

	t.Run("fix_not_planned_never_becomes_overdue", func(t *testing.T) {
		res := EvaluateWithAdvisory(p, "CRITICAL", "", "", "fix_not_planned", discoveredPast, now)
		if res.Status != StatusFixNotPlanned {
			t.Fatalf("got status %q, want fix_not_planned", res.Status)
		}
	})

	t.Run("under_investigation_advisory_adds_grace_days", func(t *testing.T) {
		res := EvaluateWithAdvisory(p, "CRITICAL", "", "", "under_investigation", discoveredRecent, now)
		if res.Status != StatusUnderInvestigation || res.DueDate != "2026-11-05" {
			t.Fatalf("got %+v, want under_investigation due 2026-11-05", res)
		}
	})

	t.Run("vex_takes_precedence_over_advisory_status", func(t *testing.T) {
		res := EvaluateWithAdvisory(p, "CRITICAL", "fixed", "", "pending_upstream_fix", discoveredPast, now)
		if res.Status != StatusFixed {
			t.Fatalf("got status %q, want fixed", res.Status)
		}
		res2 := EvaluateWithAdvisory(p, "CRITICAL", "affected", "", "fix_not_planned", discoveredRecent, now)
		if res2.Status != StatusOpen {
			t.Fatalf("got status %q, want open", res2.Status)
		}
	})
}

func intPtr(v int) *int { return &v }
