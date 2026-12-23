package remediation

import (
	"math"
	"strings"
	"time"

	"github.com/seebom-labs/bomhort/backend/pkg/dto"
)

// Remediation status vocabulary derived from effective VEX status and SLA due date.
const (
	StatusOpen        = "open"
	StatusInProgress  = "in_progress"
	StatusMitigated   = "mitigated"
	StatusFixed       = "fixed"
	StatusNotAffected = "not_affected"
	StatusOverdue     = "overdue"
)

// ValidStatus reports whether s is a supported ?status= filter value.
func ValidStatus(s string) bool {
	switch s {
	case StatusOpen, StatusInProgress, StatusMitigated, StatusFixed, StatusNotAffected, StatusOverdue:
		return true
	default:
		return false
	}
}

// Result holds the query-time derived remediation state for one finding.
type Result struct {
	Status        string
	DueDate       string
	DueDateSource string
	DaysRemaining *int
}

// Evaluate computes the remediation status, target due date, and remaining days
// for a single finding at reference time now.
func Evaluate(p Policy, severity, vexStatus, vexActionStatement string, discoveredAt time.Time, kevListed bool, kevDueDate string, now time.Time) Result {
	vex := strings.ToLower(strings.TrimSpace(vexStatus))
	action := strings.TrimSpace(vexActionStatement)

	var baseStatus string
	switch vex {
	case "not_affected":
		baseStatus = StatusNotAffected
	case "fixed":
		baseStatus = StatusFixed
	case "under_investigation":
		baseStatus = StatusInProgress
	case "affected":
		if action != "" {
			baseStatus = StatusInProgress
		} else {
			baseStatus = StatusOpen
		}
	default:
		baseStatus = StatusOpen
	}

	if p.PausesClock(vex) || discoveredAt.IsZero() {
		return Result{Status: baseStatus}
	}

	slaDays := p.DaysForSeverity(severity)
	if vex == "under_investigation" {
		slaDays += p.UnderInvestigationGraceDays
	}

	due := discoveredAt.UTC().AddDate(0, 0, slaDays)
	dueSource := "sla"
	if p.KEVOverridesSLA && kevListed {
		if kevDay, err := time.Parse("2006-01-02", kevDueDate); err == nil && kevDay.Year() > 1970 {
			// A date-only KEV deadline remains due throughout its UTC calendar day.
			kevDeadline := kevDay.AddDate(0, 0, 1).Add(-time.Second)
			if kevDeadline.Before(due) {
				due = kevDeadline
				dueSource = "kev"
			}
		}
	}
	daysRem := int(math.Floor(due.Sub(now.UTC()).Hours() / 24))

	status := baseStatus
	if (status == StatusOpen || status == StatusInProgress) && daysRem < 0 {
		status = StatusOverdue
	}

	return Result{
		Status:        status,
		DueDate:       due.Format("2006-01-02"),
		DueDateSource: dueSource,
		DaysRemaining: &daysRem,
	}
}

// ApplyToItem populates the derived remediation fields on one VulnerabilityListItem.
func ApplyToItem(p Policy, item *dto.VulnerabilityListItem, now time.Time) {
	if item == nil {
		return
	}
	discovered, _ := parseTimestamp(item.DiscoveredAt)
	res := Evaluate(p, item.Severity, item.VEXStatus, item.VEXActionStatement, discovered, item.KEVListed, item.KEVDueDate, now)
	item.SLAStatus = res.Status
	item.DueDate = res.DueDate
	item.DueDateSource = res.DueDateSource
	item.DaysRemaining = res.DaysRemaining
}

// ApplyToList populates the derived remediation fields on every item in items.
func ApplyToList(p Policy, items []dto.VulnerabilityListItem, now time.Time) {
	for i := range items {
		ApplyToItem(p, &items[i], now)
	}
}

func parseTimestamp(raw string) (time.Time, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return time.Time{}, false
	}
	if t, err := time.Parse(time.RFC3339, raw); err == nil {
		return t, true
	}
	if t, err := time.Parse(time.RFC3339Nano, raw); err == nil {
		return t, true
	}
	return time.Time{}, false
}
