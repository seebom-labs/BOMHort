package clickhouse

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/seebom-labs/bomhort/backend/internal/kev"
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

func TestAttachKEV_PlaceholderEpochDatesOmitted(t *testing.T) {
	epoch := time.Unix(0, 0).UTC()
	entries := map[string][]kevEntry{
		"CVE-2024-99999": {
			{
				Source:    kev.SourceCISA,
				CVEID:     "CVE-2024-99999",
				DateAdded: epoch,
				DueDate:   epoch,
			},
		},
	}
	items := []dto.VulnerabilityListItem{{VulnID: "CVE-2024-99999"}}
	attachKEV(items, entries)

	if !items[0].KEVListed {
		t.Fatal("expected KEVListed=true when dates are placeholder epoch")
	}
	if items[0].KEVDateAdded != "" || items[0].KEVDueDate != "" {
		t.Errorf("placeholder dates leaked: added=%q due=%q, want empty strings", items[0].KEVDateAdded, items[0].KEVDueDate)
	}
}

func TestBuildKEVStatusResponse_StatesAndEnabled(t *testing.T) {
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)

	// Failed first sync (0 entries, no prior snapshot) -> sync_failed, not missing.
	failedFirst := buildKEVStatusResponse(
		true,
		[]string{kev.SourceCISA},
		map[string]kev.SyncStatus{
			kev.SourceCISA: {
				Source:        kev.SourceCISA,
				Status:        kev.SyncResultFailed,
				LastAttemptAt: now,
				LastError:     "fetch: HTTP 503",
			},
		},
		map[string]kev.SnapshotMeta{},
	)
	if !failedFirst.Enabled || failedFirst.State != "sync_failed" || failedFirst.Sources[0].State != "sync_failed" {
		t.Errorf("failed first sync = %+v, want enabled=true state=sync_failed", failedFirst)
	}

	// All sources skipped -> enabled becomes false and state is disabled even if gateway flag is true.
	allOff := buildKEVStatusResponse(
		true,
		[]string{kev.SourceCISA},
		map[string]kev.SyncStatus{
			kev.SourceCISA: {
				Source:        kev.SourceCISA,
				Status:        kev.SyncResultSkipped,
				LastAttemptAt: now,
			},
		},
		map[string]kev.SnapshotMeta{},
	)
	if allOff.Enabled {
		t.Errorf("all sources skipped: Enabled = true, want false (%+v)", allOff)
	}
	if allOff.State != "disabled" || allOff.Sources[0].State != "disabled" {
		t.Errorf("all sources skipped: State = %q, want disabled (%+v)", allOff.State, allOff)
	}
}
