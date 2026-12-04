package clickhouse

import (
	"strings"
	"testing"
	"time"

	"github.com/seebom-labs/bomhort/backend/internal/cvelist"
	"github.com/seebom-labs/bomhort/backend/pkg/dto"
)

func TestAttachCVERecords(t *testing.T) {
	ts := time.Date(2025, 2, 1, 10, 30, 0, 0, time.UTC)
	recs := map[string]cvelist.Record{
		"CVE-2024-3094": {
			CVEID:               "CVE-2024-3094",
			CNACVSS:             10.0,
			CNACVSSVector:       "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
			CNACVSSVersion:      "3.1",
			ADPCVSS:             9.8,
			SSVCExploitation:    "active",
			SSVCAutomatable:     "yes",
			SSVCTechnicalImpact: "total",
			SSVCTimestamp:       ts,
			CWEIDs:              []string{"CWE-506"},
		},
		"CVE-2024-9999": {
			CVEID:            "CVE-2024-9999",
			ADPCVSS:          7.5,
			ADPCVSSVector:    "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
			ADPCVSSVersion:   "3.1",
			SSVCExploitation: "poc",
			SSVCTimestamp:    ts,
		},
	}

	items := []dto.VulnerabilityListItem{
		{VulnID: "GHSA-1234", Aliases: []string{"CVE-2024-3094"}},
		{VulnID: "CVE-2024-9999", CWEIDs: []string{"CWE-79"}, CVSSScore: 8.1, CVSSSource: "osv"},
		{VulnID: "CVE-2024-0000"},
	}

	attachCVERecords(items, recs)

	if items[0].SSVCExploitation != "active" || items[0].SSVCAutomatable != "yes" || items[0].SSVCTechnicalImpact != "total" {
		t.Errorf("items[0] SSVC = (%q, %q, %q)", items[0].SSVCExploitation, items[0].SSVCAutomatable, items[0].SSVCTechnicalImpact)
	}
	if items[0].SSVCTimestamp != "2025-02-01T10:30:00Z" {
		t.Errorf("items[0] SSVCTimestamp = %q", items[0].SSVCTimestamp)
	}
	if items[0].CVSSScore != 10.0 || items[0].CVSSSource != "cna" {
		t.Errorf("items[0] CVSS = %v (%q), want 10.0 (cna)", items[0].CVSSScore, items[0].CVSSSource)
	}
	if len(items[0].CWEIDs) != 1 || items[0].CWEIDs[0] != "CWE-506" {
		t.Errorf("items[0] CWEIDs = %v, want [CWE-506]", items[0].CWEIDs)
	}

	// Existing OSV CVSS and CWEs must not be overwritten.
	if items[1].CVSSScore != 8.1 || items[1].CVSSSource != "osv" {
		t.Errorf("items[1] CVSS = %v (%q), want 8.1 (osv)", items[1].CVSSScore, items[1].CVSSSource)
	}
	if len(items[1].CWEIDs) != 1 || items[1].CWEIDs[0] != "CWE-79" {
		t.Errorf("items[1] CWEIDs = %v, want [CWE-79]", items[1].CWEIDs)
	}
	if items[1].SSVCExploitation != "poc" {
		t.Errorf("items[1] SSVCExploitation = %q, want poc", items[1].SSVCExploitation)
	}

	if items[2].SSVCExploitation != "" || items[2].CVSSScore != 0 {
		t.Errorf("items[2] should be unchanged: %+v", items[2])
	}
}

func TestVulnWhereSSVCFilter(t *testing.T) {
	where, args := vulnWhere("", VulnFilter{SSVCExploitation: "active"})
	if !strings.Contains(where, "cve_records") || !strings.Contains(where, "ssvc_exploitation") {
		t.Fatalf("unexpected where = %q", where)
	}
	if len(args) != 2 || args[0] != "active" || args[1] != "active" {
		t.Fatalf("unexpected args = %v", args)
	}

	unrepWhere, unrepArgs := vulnWhere("", VulnFilter{SSVCExploitation: "unreported"})
	if !strings.Contains(unrepWhere, "NOT IN") || !strings.Contains(unrepWhere, "'active', 'poc', 'none'") {
		t.Fatalf("unexpected unreported where = %q", unrepWhere)
	}
	if len(unrepArgs) != 0 {
		t.Fatalf("unexpected unreported args = %v", unrepArgs)
	}
}
