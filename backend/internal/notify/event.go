package notify

import (
	"strings"
	"time"

	"github.com/seebom-labs/bomhort/backend/internal/osvutil"
	"github.com/seebom-labs/bomhort/backend/pkg/models"
)

// Event represents one minimal BOMHort notification event. It intentionally
// excludes full SBOM documents, package inventories, and raw OSV JSON blobs so
// webhook receivers only see what they need to triage the alert (#651).
type Event struct {
	Type         EventType
	Timestamp    time.Time
	SBOMID       string
	DocumentName string
	Project      string
	Cluster      string
	Namespace    string
	Origin       string
	Finding      *FindingDetail
	SBOM         *SBOMSummary
	Policy       *PolicyViolationDetail
}

// FindingDetail holds minimal finding attributes for finding.new / finding.kev.
type FindingDetail struct {
	VulnID       string `json:"vuln_id"`
	CVEID        string `json:"cve_id,omitempty"`
	Severity     string `json:"severity"`
	KEV          bool   `json:"kev,omitempty"`
	PURL         string `json:"purl"`
	FixedVersion string `json:"fixed_version,omitempty"`
	Summary      string `json:"summary,omitempty"`
}

// SBOMSummary holds minimal counts for sbom.ingested (no package inventory).
type SBOMSummary struct {
	PackageCount int `json:"package_count"`
	VulnCount    int `json:"vuln_count"`
}

// PolicyViolationDetail holds minimal counts for policy.violation (no package list).
type PolicyViolationDetail struct {
	LicenseID         string `json:"license_id"`
	Category          string `json:"category"`
	NonCompliantCount int    `json:"non_compliant_count"`
}

// DedupKey identifies the underlying subject of an event so that a single
// finding matching multiple rules or both finding.new and finding.kev still
// produces at most one delivery per target.
func (e Event) DedupKey() string {
	switch e.Type {
	case EventFindingNew, EventFindingKEV:
		if e.Finding == nil {
			return "finding|" + e.SBOMID
		}
		if e.Project != "" {
			return "finding|" + e.Cluster + "|" + e.Project + "|" + e.Finding.VulnID + "|" + e.Finding.PURL
		}
		return "finding|" + e.SBOMID + "|" + e.Finding.VulnID + "|" + e.Finding.PURL
	case EventSBOMIngested:
		return "sbom|" + e.SBOMID
	case EventPolicyViolation:
		lic := ""
		if e.Policy != nil {
			lic = e.Policy.LicenseID
		}
		return "policy|" + e.SBOMID + "|" + lic
	default:
		return string(e.Type) + "|" + e.SBOMID
	}
}

// EventsForVulnerability builds finding.new (and finding.kev when kev is true)
// events from a stored Vulnerability row.
func EventsForVulnerability(v models.Vulnerability, origin string, kev bool) []Event {
	ts := v.DiscoveredAt.UTC()
	if ts.IsZero() {
		ts = time.Now().UTC()
	}
	detail := &FindingDetail{
		VulnID:       v.VulnID,
		CVEID:        osvutil.CVEID(v.VulnID, v.Aliases),
		Severity:     strings.ToUpper(v.Severity),
		KEV:          kev,
		PURL:         v.PURL,
		FixedVersion: v.FixedVersion,
		Summary:      truncate(v.Summary, 240),
	}
	base := Event{
		Timestamp: ts,
		SBOMID:    v.SBOMID.String(),
		Project:   v.Project,
		Cluster:   v.Cluster,
		Namespace: v.Namespace,
		Origin:    origin,
		Finding:   detail,
	}
	if kev {
		// Emit finding.kev first so a rule matching both events delivers with
		// the more specific finding.kev label while dedup prevents a second send.
		kevEv := base
		kevEv.Type = EventFindingKEV
		newEv := base
		newEv.Type = EventFindingNew
		return []Event{kevEv, newEv}
	}
	base.Type = EventFindingNew
	return []Event{base}
}

// EventForSBOMIngested builds a minimal sbom.ingested event (counts only).
func EventForSBOMIngested(s models.SBOM, packageCount, vulnCount int) Event {
	ts := s.IngestedAt.UTC()
	if ts.IsZero() {
		ts = time.Now().UTC()
	}
	project := s.Project
	if project == "" {
		project = s.DocumentName
	}
	return Event{
		Type:         EventSBOMIngested,
		Timestamp:    ts,
		SBOMID:       s.SBOMID.String(),
		DocumentName: s.DocumentName,
		Project:      project,
		Cluster:      s.Cluster,
		Namespace:    s.Namespace,
		Origin:       s.Origin,
		SBOM: &SBOMSummary{
			PackageCount: packageCount,
			VulnCount:    vulnCount,
		},
	}
}

// EventForLicenseViolation builds a minimal policy.violation event for a
// non-compliant license group (count only, no package inventory list).
func EventForLicenseViolation(lc models.LicenseCompliance, origin string) Event {
	ts := lc.CheckedAt.UTC()
	if ts.IsZero() {
		ts = time.Now().UTC()
	}
	return Event{
		Type:      EventPolicyViolation,
		Timestamp: ts,
		SBOMID:    lc.SBOMID.String(),
		Project:   lc.Project,
		Cluster:   lc.Cluster,
		Namespace: lc.Namespace,
		Origin:    origin,
		Policy: &PolicyViolationDetail{
			LicenseID:         lc.LicenseID,
			Category:          lc.Category,
			NonCompliantCount: len(lc.NonCompliantPackages),
		},
	}
}

func truncate(s string, max int) string {
	s = strings.TrimSpace(s)
	if len(s) <= max {
		return s
	}
	return s[:max-1] + "…"
}
