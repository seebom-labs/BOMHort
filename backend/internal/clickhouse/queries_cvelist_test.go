package clickhouse

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/seebom-labs/bomhort/backend/internal/cvelist"
	"github.com/seebom-labs/bomhort/backend/pkg/dto"
)

func TestAttachCVERecords_SSVC_And_CVSSFallbackChain(t *testing.T) {
	ts := time.Date(2025, 2, 1, 10, 0, 0, 0, time.UTC)
	records := map[string]cvelist.Record{
		"CVE-2024-45338": {
			CVEID:               "CVE-2024-45338",
			CNACVSSScore:        7.5,
			CNACVSSVector:       "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
			CNACVSSVersion:      "3.1",
			ADPCVSSScore:        5.3,
			ADPCVSSVector:       "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L",
			ADPCVSSVersion:      "3.1",
			SSVCExploitation:    "active",
			SSVCAutomatable:     "yes",
			SSVCTechnicalImpact: "total",
			SSVCTimestamp:       ts,
			CWEIDs:              []string{"CWE-1333", "CWE-405"},
		},
		"CVE-2025-1002": {
			CVEID:               "CVE-2025-1002",
			ADPCVSSScore:        8.8,
			ADPCVSSVector:       "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
			ADPCVSSVersion:      "3.1",
			SSVCExploitation:    "poc",
			SSVCAutomatable:     "no",
			SSVCTechnicalImpact: "partial",
			SSVCTimestamp:       ts,
			CWEIDs:              []string{"CWE-79"},
		},
	}

	items := []dto.VulnerabilityListItem{
		// 1. OSV CVSS already populated -> OSV wins over CNA/ADP, SSVC still attaches, existing CWE preserved.
		{VulnID: "GO-2024-3333", Aliases: []string{"CVE-2024-45338"}, CWEIDs: []string{"CWE-776"}},
		// 2. Same CVE without OSV CVSS and without OSV CWE -> CNA CVSS wins over ADP, CWEs backfilled.
		{VulnID: "CVE-2024-45338"},
		// 3. No OSV CVSS, no CNA CVSS -> ADP CVSS wins.
		{VulnID: "GHSA-xxxx-yyyy-zzzz", Aliases: []string{"CVE-2025-1002"}},
	}
	applyOSVCVSS(&items[0], `[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}]`)
	attachCVERecords(items, records)

	if items[0].CVSSSource != "osv" || items[0].CVSSScore == nil || *items[0].CVSSScore != 9.8 {
		t.Fatalf("item[0] CVSS = (%q, %v), want osv / 9.8", items[0].CVSSSource, items[0].CVSSScore)
	}
	if !slices.Equal(items[0].CWEIDs, []string{"CWE-776"}) {
		t.Errorf("item[0] CWEIDs overwritten: %v", items[0].CWEIDs)
	}
	if items[0].SSVCDecision != "Act" || items[0].SSVCTimestamp != "2025-02-01T10:00:00Z" {
		t.Errorf("item[0] SSVC = (%q, %q)", items[0].SSVCDecision, items[0].SSVCTimestamp)
	}

	if items[1].CVSSSource != "cna" || items[1].CVSSScore == nil || *items[1].CVSSScore != 7.5 {
		t.Errorf("item[1] CVSS = (%q, %v), want cna / 7.5", items[1].CVSSSource, items[1].CVSSScore)
	}
	if !slices.Equal(items[1].CWEIDs, []string{"CWE-1333", "CWE-405"}) {
		t.Errorf("item[1] CWEIDs = %v, want fallback CWEs", items[1].CWEIDs)
	}

	if items[2].CVSSSource != "adp" || items[2].CVSSScore == nil || *items[2].CVSSScore != 8.8 {
		t.Errorf("item[2] CVSS = (%q, %v), want adp / 8.8", items[2].CVSSSource, items[2].CVSSScore)
	}
	if items[2].SSVCDecision != "Track" || items[2].SSVCExploitation != "poc" {
		t.Errorf("item[2] SSVC = (%q, %q)", items[2].SSVCDecision, items[2].SSVCExploitation)
	}
}

func TestSSVCExploitationPredicateShape(t *testing.T) {
	where, args := vulnWhere("", VulnFilter{SSVCExploitation: "active"})
	for _, frag := range []string{"vuln_id IN (", "arrayExists(a -> a IN (", "cve_records", "ssvc_exploitation = ?"} {
		if !strings.Contains(where, frag) {
			t.Errorf("ssvc predicate lacks %q:\n%s", frag, where)
		}
	}
	if len(args) != 2 || args[0] != "active" || args[1] != "active" {
		t.Errorf("args = %v, want [active active]", args)
	}
	if strings.Contains(ssvcExploitationPredicate, "FROM vulnerabilities") {
		t.Errorf("ssvc predicate rescans vulnerabilities:\n%s", ssvcExploitationPredicate)
	}
	if plain, _ := vulnWhere("", VulnFilter{}); strings.Contains(plain, "cve_records") {
		t.Error("ssvc predicate applied when SSVCExploitation is empty")
	}
}
