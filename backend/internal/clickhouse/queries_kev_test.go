package clickhouse

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/seebom-labs/bomhort/backend/pkg/dto"
)

func TestAttachKEV(t *testing.T) {
	added := time.Date(2021, 12, 10, 0, 0, 0, 0, time.UTC)
	due := time.Date(2021, 12, 24, 0, 0, 0, 0, time.UTC)
	entries := map[string][]kevEntry{
		"CVE-2021-44228": {
			{
				Source:             "cisa",
				CVEID:              "CVE-2021-44228",
				DateAdded:          added,
				DueDate:            due,
				KnownRansomwareUse: true,
				RequiredAction:     "Apply updates per vendor instructions.",
			},
		},
	}

	items := []dto.VulnerabilityListItem{
		{VulnID: "GHSA-jfh8-c2jp-5v3q", Aliases: []string{"CVE-2021-44228"}},
		{VulnID: "CVE-2021-44228"},
		{VulnID: "CVE-2099-0001", KEVListed: true, KEVSources: []string{"stale"}},
	}

	attachKEV(items, entries)

	if !items[0].KEVListed || !items[0].KEVRansomware || items[0].KEVDateAdded != "2021-12-10" || items[0].KEVDueDate != "2021-12-24" {
		t.Errorf("alias match failed: %+v", items[0])
	}
	if !slices.Equal(items[0].KEVSources, []string{"cisa"}) {
		t.Errorf("KEVSources = %v, want [cisa]", items[0].KEVSources)
	}
	if !items[1].KEVListed || items[1].KEVRequiredAction != "Apply updates per vendor instructions." {
		t.Errorf("direct CVE match failed: %+v", items[1])
	}
	if items[2].KEVListed || items[2].KEVSources != nil || items[2].KEVDateAdded != "" {
		t.Errorf("non-KEV item should be cleared: %+v", items[2])
	}
}

func TestVulnWhere_KEVFilter(t *testing.T) {
	where, _ := vulnWhere("", VulnFilter{KEVOnly: true})
	for _, frag := range []string{"vuln_id IN (", "arrayExists(a -> a IN (", "max(fetched_at)", "kev_catalog"} {
		if !strings.Contains(where, frag) {
			t.Errorf("vulnWhere(KEVOnly=true) missing %q in:\n%s", frag, where)
		}
	}
	if where, _ := vulnWhere("", VulnFilter{}); strings.Contains(where, "kev_catalog") {
		t.Errorf("unfiltered vulnWhere should not reference kev_catalog: %s", where)
	}
}

func TestVulnerabilityListSQLSorted_KEVFirstWithinSeverity(t *testing.T) {
	sql := vulnerabilityListSQLSorted("", "")
	if !strings.Contains(sql, "v.severity ASC, if(") || !strings.Contains(sql, "kev_catalog") {
		t.Errorf("default vulnerabilityListSQLSorted should sort KEV first within severity:\n%s", sql)
	}
}
