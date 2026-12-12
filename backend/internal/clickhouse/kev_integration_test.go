package clickhouse

import (
	"context"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/seebom-labs/bomhort/backend/internal/kev"
	"github.com/seebom-labs/bomhort/backend/pkg/models"
)

func TestKEVCatalogOnFindingsSeeded(t *testing.T) {
	c := testClient(t)
	f := insertAliasFixture(t, c)
	ctx := context.Background()

	// Insert a second non-KEV finding of the same severity (HIGH) with a newer
	// discovered_at in the same SBOM so we can verify KEV-first sorting within
	// a severity bucket.
	nonKEVID := fmt.Sprintf("CVE-2099-%04d", time.Now().UnixNano()%9000+1000)
	sbomUUID, err := uuid.Parse(f.sbomID)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.InsertVulnerabilities(ctx, []models.Vulnerability{{
		SBOMID:       sbomUUID,
		SourceFile:   "kev-sort.spdx.json",
		VulnID:       nonKEVID,
		PURL:         "pkg:golang/example.com/nonkev@v1.0.0",
		Severity:     "HIGH",
		Summary:      "Non-KEV newer high finding",
		DiscoveredAt: time.Now().UTC().Add(time.Minute),
	}}); err != nil {
		t.Fatal(err)
	}

	source := "kev-fx-" + f.project
	oldTime := time.Now().UTC().Add(-48 * time.Hour).Truncate(time.Second)
	now := oldTime.Add(24 * time.Hour)
	added := time.Date(2024, 5, 1, 0, 0, 0, 0, time.UTC)
	due := time.Date(2024, 5, 22, 0, 0, 0, 0, time.UTC)

	if err := c.InsertKEVEntries(ctx, []kev.Row{{
		Entry: kev.Entry{
			Source:         source,
			CVEID:          fmt.Sprintf("CVE-2097-%s", f.cveID[9:]),
			DateAdded:      added,
			DueDate:        due,
			RequiredAction: "Old snapshot entry.",
		},
		CatalogVersion: "2024.05.01",
		DateReleased:   "2024-05-01T12:00:00Z",
		FetchedAt:      oldTime,
	}}); err != nil {
		t.Fatal(err)
	}
	if err := c.InsertKEVEntries(ctx, []kev.Row{{
		Entry: kev.Entry{
			Source:             source,
			CVEID:              f.cveID,
			DateAdded:          added,
			DueDate:            due,
			KnownRansomwareUse: true,
			RequiredAction:     "Apply vendor patch immediately.",
		},
		CatalogVersion: "2024.05.02",
		DateReleased:   "2024-05-02T12:00:00Z",
		FetchedAt:      now,
	}}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = c.Conn.Exec(ctx, "ALTER TABLE kev_catalog DELETE WHERE source = ? SETTINGS mutations_sync = 1", source)
		_ = c.Conn.Exec(ctx, "ALTER TABLE kev_sync_status DELETE WHERE source = ? SETTINGS mutations_sync = 1", source)
	})

	meta, err := c.LatestKEVMeta(ctx, source)
	if err != nil {
		t.Fatal(err)
	}
	if meta.CatalogVersion != "2024.05.02" || meta.DateReleased != "2024-05-02T12:00:00Z" || meta.EntryCount != 1 {
		t.Errorf("LatestKEVMeta = %+v, want 2024.05.02 / 2024-05-02T12:00:00Z / count=1", meta)
	}

	if err := c.RecordKEVSyncStatus(ctx, kev.SyncStatus{
		Source:         source,
		Status:         kev.SyncResultLoaded,
		CatalogVersion: "2024.05.02",
		DateReleased:   "2024-05-02T12:00:00Z",
		EntryCount:     1,
		LastAttemptAt:  now,
		LastSuccessAt:  now,
	}); err != nil {
		t.Fatal(err)
	}
	statusResp, err := c.QueryKEVStatus(ctx, true)
	if err != nil {
		t.Fatal(err)
	}
	var foundSource bool
	for _, s := range statusResp.Sources {
		if s.Source == source {
			foundSource = true
			if s.State != "ok" || s.CatalogVersion != "2024.05.02" || s.EntryCount != 1 || s.LastResult != kev.SyncResultLoaded {
				t.Errorf("QueryKEVStatus source = %+v, want state=ok loaded v2024.05.02", s)
			}
		}
	}
	if !foundSource {
		t.Errorf("QueryKEVStatus missing source %s in %+v", source, statusResp.Sources)
	}

	// Per-SBOM listing: KEV finding (matched via alias) is sorted before newer non-KEV HIGH finding.
	vulns, err := c.QuerySBOMVulnerabilities(ctx, f.sbomID, "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if len(vulns) != 2 {
		t.Fatalf("expected 2 SBOM vulns, got %d: %+v", len(vulns), vulns)
	}
	if !vulns[0].KEVListed || vulns[0].VulnID != f.goID {
		t.Fatalf("expected KEV finding %s first in SBOM listing, got %+v", f.goID, vulns)
	}
	if !vulns[0].KEVRansomware || vulns[0].KEVDateAdded != "2024-05-01" || vulns[0].KEVDueDate != "2024-05-22" {
		t.Errorf("KEV metadata mismatch: %+v", vulns[0])
	}
	if !slices.Equal(vulns[0].KEVSources, []string{source}) {
		t.Errorf("KEVSources = %v, want [%s]", vulns[0].KEVSources, source)
	}
	if vulns[1].KEVListed {
		t.Errorf("second finding should not be KEV-listed: %+v", vulns[1])
	}

	// Project detail KEVCount and project vulnerability listing.
	detail, err := c.QueryProjectDetail(ctx, f.project)
	if err != nil {
		t.Fatal(err)
	}
	if detail.KEVCount != 1 {
		t.Errorf("ProjectDetail.KEVCount = %d, want 1", detail.KEVCount)
	}

	projVulns, err := c.QueryProjectVulnerabilities(ctx, f.project, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(projVulns) != 2 || !projVulns[0].KEVListed {
		t.Errorf("project listing should put KEV finding first: %+v", projVulns)
	}

	// DashboardStats KEVCount filtered to project.
	stats, err := c.QueryDashboardStats(ctx, VulnFilter{Projects: []string{f.project}})
	if err != nil {
		t.Fatal(err)
	}
	if stats.KEVCount != 1 {
		t.Errorf("DashboardStats.KEVCount = %d, want 1", stats.KEVCount)
	}

	// ?kev=true filter on global, SBOM, and project lists returns only the KEV finding.
	filtered, err := c.QueryVulnerabilities(ctx, 1, 50, "", VulnFilter{Projects: []string{f.project}, KEVOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	if filtered.Total != 1 || len(filtered.Data) != 1 || !filtered.Data[0].KEVListed {
		t.Errorf("global ?kev=true: total=%d data=%+v", filtered.Total, filtered.Data)
	}

	sbomKEVOnly, err := c.QuerySBOMVulnerabilitiesWithOptions(ctx, f.sbomID, "", "", "", VulnListOptions{KEVOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(sbomKEVOnly) != 1 || !sbomKEVOnly[0].KEVListed || sbomKEVOnly[0].VulnID != f.goID {
		t.Errorf("SBOM ?kev=true: got %+v, want only %s", sbomKEVOnly, f.goID)
	}

	projKEVOnly, err := c.QueryProjectVulnerabilitiesWithOptions(ctx, f.project, "", VulnListOptions{KEVOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(projKEVOnly) != 1 || !projKEVOnly[0].KEVListed || projKEVOnly[0].VulnID != f.goID {
		t.Errorf("project ?kev=true: got %+v, want only %s", projKEVOnly, f.goID)
	}

	// Streaming export cursor enriches KEV fields via one-shot catalogue load.
	cur, err := c.StreamVulnerabilities(ctx, "", VulnFilter{Projects: []string{f.project}})
	if err != nil {
		t.Fatal(err)
	}
	var streamedKEV int
	for cur.Next() {
		if cur.Item().KEVListed {
			streamedKEV++
		}
	}
	if err := cur.Err(); err != nil {
		t.Fatal(err)
	}
	_ = cur.Close()
	if streamedKEV != 1 {
		t.Errorf("StreamVulnerabilities KEV count = %d, want 1", streamedKEV)
	}

	// Failed sync status reports sync_failed (not ok) while keeping snapshot metadata.
	if err := c.RecordKEVSyncStatus(ctx, kev.SyncStatus{
		Source:         source,
		Status:         kev.SyncResultFailed,
		CatalogVersion: "2024.05.02",
		DateReleased:   "2024-05-02T12:00:00Z",
		EntryCount:     1,
		LastAttemptAt:  now.Add(10 * time.Minute),
		LastSuccessAt:  now,
		LastError:      "fetch: HTTP 503",
	}); err != nil {
		t.Fatal(err)
	}
	failedResp, err := c.QueryKEVStatus(ctx, true)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range failedResp.Sources {
		if s.Source == source && (s.State != "sync_failed" || s.LastError != "fetch: HTTP 503") {
			t.Errorf("failed sync status = %+v, want state=sync_failed with last_error", s)
		}
	}

	// Skipped sync status reports disabled even when gateway enabled=true.
	if err := c.RecordKEVSyncStatus(ctx, kev.SyncStatus{
		Source:        source,
		Status:        kev.SyncResultSkipped,
		LastAttemptAt: now.Add(20 * time.Minute),
	}); err != nil {
		t.Fatal(err)
	}
	disabledResp, err := c.QueryKEVStatus(ctx, true)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range disabledResp.Sources {
		if s.Source == source && s.State != "disabled" {
			t.Errorf("skipped sync status = %+v, want state=disabled", s)
		}
	}

	// Failed first sync (0 entries, no prior snapshot) reports sync_failed, not missing.
	freshFailSource := "kev-fail-" + f.project
	t.Cleanup(func() {
		_ = c.Conn.Exec(ctx, "ALTER TABLE kev_sync_status DELETE WHERE source = ? SETTINGS mutations_sync = 1", freshFailSource)
	})
	if err := c.RecordKEVSyncStatus(ctx, kev.SyncStatus{
		Source:        freshFailSource,
		Status:        kev.SyncResultFailed,
		LastAttemptAt: now,
		LastError:     "fetch: HTTP 503",
	}); err != nil {
		t.Fatal(err)
	}
	freshFailResp, err := c.QueryKEVStatus(ctx, true)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range freshFailResp.Sources {
		if s.Source == freshFailSource && s.State != "sync_failed" {
			t.Errorf("failed first sync status = %+v, want state=sync_failed (not missing)", s)
		}
	}

	// Zero dates (unreadable feed dates) round-trip through ClickHouse Date as empty strings, not 1970-01-01.
	if err := c.InsertKEVEntries(ctx, []kev.Row{{
		Entry: kev.Entry{
			Source: source,
			CVEID:  f.cveID,
		},
		CatalogVersion: "2024.05.02b",
		DateReleased:   "2024-05-02T18:00:00Z",
		FetchedAt:      now.Add(30 * time.Minute),
	}}); err != nil {
		t.Fatal(err)
	}
	zeroDateFiltered, err := c.QueryVulnerabilities(ctx, 1, 50, "", VulnFilter{Projects: []string{f.project}, KEVOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(zeroDateFiltered.Data) != 1 || !zeroDateFiltered.Data[0].KEVListed {
		t.Fatalf("zero-date KEV entry lost flag: %+v", zeroDateFiltered.Data)
	}
	if zeroDateFiltered.Data[0].KEVDateAdded != "" || zeroDateFiltered.Data[0].KEVDueDate != "" {
		t.Errorf("zero-date KEV entry leaked placeholder date: added=%q due=%q",
			zeroDateFiltered.Data[0].KEVDateAdded, zeroDateFiltered.Data[0].KEVDueDate)
	}

	// Snapshot replacement: newer snapshot without f.cveID drops it from KEV.
	if err := c.InsertKEVEntries(ctx, []kev.Row{{
		Entry: kev.Entry{
			Source:    source,
			CVEID:     fmt.Sprintf("CVE-2096-%s", f.cveID[9:]),
			DateAdded: added,
			DueDate:   due,
		},
		CatalogVersion: "2024.05.03",
		DateReleased:   "2024-05-03T12:00:00Z",
		FetchedAt:      now.Add(time.Hour),
	}}); err != nil {
		t.Fatal(err)
	}
	filtered, err = c.QueryVulnerabilities(ctx, 1, 50, "", VulnFilter{Projects: []string{f.project}, KEVOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	if filtered.Total != 0 {
		t.Errorf("finding still KEV-listed after snapshot dropped its CVE: %+v", filtered.Data)
	}
}
