package remediation

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"sync"

	json "github.com/goccy/go-json"
)

// SLADays holds the remediation window in days for each severity bucket.
type SLADays struct {
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
}

// Policy defines the operator-configured remediation SLA policy
// (remediation-policy.json). Due dates and overdue status are derived at query
// time from this policy so changing it never requires re-ingesting SBOMs.
type Policy struct {
	Description                 string   `json:"description,omitempty"`
	SLADays                     SLADays  `json:"sla_days"`
	KEVOverridesSLA             bool     `json:"kev_overrides_sla"`
	ClockStartsAt               string   `json:"clock_starts_at"`
	PausedByVEXStatus           []string `json:"paused_by_vex_status"`
	PausedByAdvisoryStatus      []string `json:"paused_by_advisory_status,omitempty"`
	UnderInvestigationGraceDays int      `json:"under_investigation_grace_days"`
}

var (
	policyMu     sync.RWMutex
	activePolicy = DefaultPolicy()
)

// DefaultPolicy returns the built-in baseline remediation SLA policy.
func DefaultPolicy() Policy {
	return Policy{
		Description: "Default remediation SLA policy. Due dates are derived at query time from discovered_at and effective VEX status.",
		SLADays: SLADays{
			Critical: 14,
			High:     30,
			Medium:   90,
			Low:      180,
		},
		KEVOverridesSLA:             true,
		ClockStartsAt:               "discovered_at",
		PausedByVEXStatus:           []string{"not_affected", "fixed"},
		UnderInvestigationGraceDays: 7,
	}
}

// GetPolicy returns a copy of the currently active remediation SLA policy.
func GetPolicy() Policy {
	policyMu.RLock()
	p := activePolicy
	policyMu.RUnlock()
	p.PausedByVEXStatus = slices.Clone(p.PausedByVEXStatus)
	p.PausedByAdvisoryStatus = slices.Clone(p.PausedByAdvisoryStatus)
	return p
}

// SetPolicy replaces the active remediation SLA policy after normalizing it.
func SetPolicy(p Policy) {
	p = normalizePolicy(p)
	policyMu.Lock()
	activePolicy = p
	policyMu.Unlock()
}

// LoadPolicy reads, validates, and activates a remediation-policy.json file.
func LoadPolicy(path string) (Policy, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Policy{}, fmt.Errorf("read remediation policy %s: %w", path, err)
	}
	p, err := ParsePolicy(data)
	if err != nil {
		return Policy{}, fmt.Errorf("parse remediation policy %s: %w", path, err)
	}
	SetPolicy(p)
	return p, nil
}

// ParsePolicy decodes and validates a remediation policy JSON document.
// Omitted optional keys fall back to DefaultPolicy(); unknown keys are rejected.
func ParsePolicy(data []byte) (Policy, error) {
	p := DefaultPolicy()
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return Policy{}, fmt.Errorf("invalid JSON: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return Policy{}, fmt.Errorf("invalid JSON: unexpected trailing data")
	}
	p = normalizePolicy(p)
	if err := p.Validate(); err != nil {
		return Policy{}, err
	}
	return p, nil
}

func normalizePolicy(p Policy) Policy {
	if strings.TrimSpace(p.ClockStartsAt) == "" {
		p.ClockStartsAt = "discovered_at"
	} else {
		p.ClockStartsAt = strings.ToLower(strings.TrimSpace(p.ClockStartsAt))
	}
	out := make([]string, 0, len(p.PausedByVEXStatus))
	for _, s := range p.PausedByVEXStatus {
		s = strings.ToLower(strings.TrimSpace(s))
		if s != "" && !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	p.PausedByVEXStatus = out
	advOut := make([]string, 0, len(p.PausedByAdvisoryStatus))
	for _, s := range p.PausedByAdvisoryStatus {
		s = strings.ToLower(strings.TrimSpace(s))
		if s != "" && !slices.Contains(advOut, s) {
			advOut = append(advOut, s)
		}
	}
	p.PausedByAdvisoryStatus = advOut
	return p
}

// MaxSLADays caps sla_days and under_investigation_grace_days at 10 years so
// ClickHouse DateTime due-date arithmetic cannot overflow past year 2106.
const MaxSLADays = 3650

// Validate checks that every SLA window and option in the policy is valid.
func (p Policy) Validate() error {
	if p.SLADays.Critical <= 0 || p.SLADays.Critical > MaxSLADays {
		return fmt.Errorf("sla_days.critical must be between 1 and %d, got %d", MaxSLADays, p.SLADays.Critical)
	}
	if p.SLADays.High <= 0 || p.SLADays.High > MaxSLADays {
		return fmt.Errorf("sla_days.high must be between 1 and %d, got %d", MaxSLADays, p.SLADays.High)
	}
	if p.SLADays.Medium <= 0 || p.SLADays.Medium > MaxSLADays {
		return fmt.Errorf("sla_days.medium must be between 1 and %d, got %d", MaxSLADays, p.SLADays.Medium)
	}
	if p.SLADays.Low <= 0 || p.SLADays.Low > MaxSLADays {
		return fmt.Errorf("sla_days.low must be between 1 and %d, got %d", MaxSLADays, p.SLADays.Low)
	}
	if p.ClockStartsAt != "discovered_at" {
		return fmt.Errorf("unsupported clock_starts_at %q (expected \"discovered_at\")", p.ClockStartsAt)
	}
	if p.UnderInvestigationGraceDays < 0 || p.UnderInvestigationGraceDays > MaxSLADays {
		return fmt.Errorf("under_investigation_grace_days must be between 0 and %d, got %d", MaxSLADays, p.UnderInvestigationGraceDays)
	}
	for _, s := range p.PausedByVEXStatus {
		switch s {
		case "not_affected", "fixed", "under_investigation", "affected":
		default:
			return fmt.Errorf("invalid VEX status %q in paused_by_vex_status", s)
		}
	}
	for _, s := range p.PausedByAdvisoryStatus {
		switch s {
		case "not_affected", "fixed", "under_investigation", "pending_upstream_fix", "fix_not_planned", "affected":
		default:
			return fmt.Errorf("invalid advisory status %q in paused_by_advisory_status", s)
		}
	}
	return nil
}

// DaysForSeverity returns the SLA window in days for the given severity label.
// Unknown or empty severities fall back to the low window.
func (p Policy) DaysForSeverity(severity string) int {
	switch strings.ToUpper(strings.TrimSpace(severity)) {
	case "CRITICAL":
		return p.SLADays.Critical
	case "HIGH":
		return p.SLADays.High
	case "MEDIUM":
		return p.SLADays.Medium
	case "LOW":
		return p.SLADays.Low
	default:
		return p.SLADays.Low
	}
}

// PausesClock reports whether the given effective VEX status stops the SLA clock.
func (p Policy) PausesClock(vexStatus string) bool {
	s := strings.ToLower(strings.TrimSpace(vexStatus))
	if s == "" {
		return false
	}
	return slices.Contains(p.PausedByVEXStatus, s)
}

// PausesClockFor reports whether the effective VEX status or fallback advisory
// status stops the SLA clock.
func (p Policy) PausesClockFor(vexStatus, advisoryStatus string) bool {
	vex := strings.ToLower(strings.TrimSpace(vexStatus))
	if vex != "" {
		return p.PausesClock(vex)
	}
	adv := strings.ToLower(strings.TrimSpace(advisoryStatus))
	if adv == "" {
		return false
	}
	if adv == "not_affected" || adv == "fixed" {
		return p.PausesClock(adv)
	}
	return slices.Contains(p.PausedByAdvisoryStatus, adv)
}
