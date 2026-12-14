package remediation

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDefaultPolicyValid(t *testing.T) {
	p := DefaultPolicy()
	if err := p.Validate(); err != nil {
		t.Fatalf("DefaultPolicy().Validate() returned error: %v", err)
	}
	if p.SLADays.Critical != 14 || p.SLADays.High != 30 || p.SLADays.Medium != 90 || p.SLADays.Low != 180 {
		t.Errorf("unexpected default SLA days: %+v", p.SLADays)
	}
	if p.UnderInvestigationGraceDays != 7 {
		t.Errorf("UnderInvestigationGraceDays = %d, want 7", p.UnderInvestigationGraceDays)
	}
	if !p.PausesClock("not_affected") || !p.PausesClock("fixed") || p.PausesClock("affected") {
		t.Errorf("unexpected PausesClock defaults: %+v", p.PausedByVEXStatus)
	}
}

func TestParsePolicy_ValidationErrors(t *testing.T) {
	tests := []struct {
		name string
		raw  string
	}{
		{"invalid json", `{not json`},
		{"zero critical", `{"sla_days":{"critical":0,"high":30,"medium":90,"low":180}}`},
		{"negative high", `{"sla_days":{"critical":14,"high":-1,"medium":90,"low":180}}`},
		{"zero medium", `{"sla_days":{"critical":14,"high":30,"medium":0,"low":180}}`},
		{"zero low", `{"sla_days":{"critical":14,"high":30,"medium":90,"low":0}}`},
		{"over max critical", `{"sla_days":{"critical":3651,"high":30,"medium":90,"low":180}}`},
		{"over max high", `{"sla_days":{"critical":14,"high":36500,"medium":90,"low":180}}`},
		{"over max medium", `{"sla_days":{"critical":14,"high":30,"medium":4000,"low":180}}`},
		{"over max low", `{"sla_days":{"critical":14,"high":30,"medium":90,"low":36500}}`},
		{"19-digit low", `{"sla_days":{"critical":14,"high":30,"medium":90,"low":9999999999999999999}}`},
		{"unsupported clock", `{"sla_days":{"critical":14,"high":30,"medium":90,"low":180},"clock_starts_at":"published_at"}`},
		{"negative grace days", `{"sla_days":{"critical":14,"high":30,"medium":90,"low":180},"under_investigation_grace_days":-2}`},
		{"over max grace days", `{"sla_days":{"critical":14,"high":30,"medium":90,"low":180},"under_investigation_grace_days":3651}`},
		{"invalid vex status", `{"sla_days":{"critical":14,"high":30,"medium":90,"low":180},"paused_by_vex_status":["bogus"]}`},
		{"unknown top-level key", `{"sla_days":{"critical":14,"high":30,"medium":90,"low":180},"under_investigation_grace_day":7}`},
		{"unknown sla_days key", `{"sla_days":{"critical":14,"high":30,"medium":90,"low":180,"info":365}}`},
		{"string sla days", `{"sla_days":{"critical":"7","high":30,"medium":90,"low":180}}`},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := ParsePolicy([]byte(tt.raw)); err == nil {
				t.Errorf("ParsePolicy(%s) succeeded, want error", tt.raw)
			}
		})
	}
}

func TestParsePolicy_AcceptsMaxSLADays(t *testing.T) {
	raw := `{"sla_days":{"critical":3650,"high":3650,"medium":3650,"low":3650},"under_investigation_grace_days":3650}`
	p, err := ParsePolicy([]byte(raw))
	if err != nil {
		t.Fatalf("ParsePolicy(max=3650) returned error: %v", err)
	}
	if p.SLADays.Critical != MaxSLADays || p.SLADays.High != MaxSLADays ||
		p.SLADays.Medium != MaxSLADays || p.SLADays.Low != MaxSLADays ||
		p.UnderInvestigationGraceDays != MaxSLADays {
		t.Errorf("unexpected parsed max policy: %+v", p)
	}
}

func TestParsePolicy_MissingKeysFallbackToDefaults(t *testing.T) {
	// Only sla_days and clock_starts_at specified: paused_by_vex_status and
	// under_investigation_grace_days must inherit DefaultPolicy() values.
	p, err := ParsePolicy([]byte(`{"sla_days":{"critical":7,"high":14,"medium":60,"low":120},"clock_starts_at":"discovered_at"}`))
	if err != nil {
		t.Fatalf("ParsePolicy() error: %v", err)
	}
	if p.SLADays.Critical != 7 || p.SLADays.Low != 120 {
		t.Errorf("SLADays = %+v, want 7/14/60/120", p.SLADays)
	}
	if p.UnderInvestigationGraceDays != 7 {
		t.Errorf("UnderInvestigationGraceDays = %d, want default 7", p.UnderInvestigationGraceDays)
	}
	if !p.PausesClock("not_affected") || !p.PausesClock("fixed") {
		t.Errorf("PausedByVEXStatus = %v, want default [not_affected fixed]", p.PausedByVEXStatus)
	}

	// Explicit empty paused_by_vex_status and 0 grace days must still be honoured.
	explicit, err := ParsePolicy([]byte(`{"paused_by_vex_status":[],"under_investigation_grace_days":0}`))
	if err != nil {
		t.Fatalf("ParsePolicy(explicit) error: %v", err)
	}
	if len(explicit.PausedByVEXStatus) != 0 || explicit.UnderInvestigationGraceDays != 0 {
		t.Errorf("explicit overrides lost: paused=%v grace=%d", explicit.PausedByVEXStatus, explicit.UnderInvestigationGraceDays)
	}
}

func TestLoadPolicy_FileAndRestore(t *testing.T) {
	orig := GetPolicy()
	t.Cleanup(func() { SetPolicy(orig) })

	dir := t.TempDir()
	path := filepath.Join(dir, "remediation-policy.json")
	content := `{
		"sla_days": { "critical": 7, "high": 15, "medium": 45, "low": 90 },
		"kev_overrides_sla": false,
		"clock_starts_at": "discovered_at",
		"paused_by_vex_status": ["NOT_AFFECTED", "fixed", "fixed"],
		"under_investigation_grace_days": 5
	}`
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write temp policy: %v", err)
	}

	loaded, err := LoadPolicy(path)
	if err != nil {
		t.Fatalf("LoadPolicy() error: %v", err)
	}
	if loaded.SLADays.Critical != 7 || loaded.UnderInvestigationGraceDays != 5 {
		t.Fatalf("unexpected loaded policy: %+v", loaded)
	}
	if len(loaded.PausedByVEXStatus) != 2 || loaded.PausedByVEXStatus[0] != "not_affected" {
		t.Errorf("expected deduplicated lowercase paused_by_vex_status, got %v", loaded.PausedByVEXStatus)
	}
	if got := GetPolicy(); got.SLADays.Critical != 7 {
		t.Errorf("GetPolicy().SLADays.Critical = %d, want 7", got.SLADays.Critical)
	}
}

func TestLoadPolicy_MissingFile(t *testing.T) {
	if _, err := LoadPolicy(filepath.Join(t.TempDir(), "does-not-exist.json")); err == nil {
		t.Fatalf("expected error for missing file")
	}
}

func TestDaysForSeverity(t *testing.T) {
	p := DefaultPolicy()
	tests := []struct {
		sev  string
		want int
	}{
		{"CRITICAL", 14},
		{"critical", 14},
		{"HIGH", 30},
		{"MEDIUM", 90},
		{"LOW", 180},
		{"UNKNOWN", 180},
		{"", 180},
	}
	for _, tt := range tests {
		if got := p.DaysForSeverity(tt.sev); got != tt.want {
			t.Errorf("DaysForSeverity(%q) = %d, want %d", tt.sev, got, tt.want)
		}
	}
}
