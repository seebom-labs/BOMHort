package main

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/seebom-labs/bomhort/backend/internal/clickhouse"
	"github.com/seebom-labs/bomhort/backend/pkg/models"
)

type fakeSBOMResolver struct {
	byRef map[string][]clickhouse.SBOMScopeTarget
	calls int
}

func (f *fakeSBOMResolver) ResolveSBOMsByProductRef(_ context.Context, ref string) ([]clickhouse.SBOMScopeTarget, error) {
	f.calls++
	return f.byRef[ref], nil
}

func TestScopeVEXStatements_ExplicitMapping(t *testing.T) {
	stmts := []models.VEXStatement{
		{ProductRef: "pkg:oci/app@1"},
		{ProductRef: "pkg:oci/other@2"},
	}
	r := &fakeSBOMResolver{}
	job := models.IngestionJob{TargetSBOMID: "11111111-1111-1111-1111-111111111111"}

	stmts = scopeVEXStatements(context.Background(), r, job, stmts)

	for i, s := range stmts {
		if s.SBOMID != job.TargetSBOMID {
			t.Errorf("statement %d: sbom_id = %q, want explicit mapping", i, s.SBOMID)
		}
	}
	if r.calls != 0 {
		t.Errorf("resolver called %d times despite explicit mapping", r.calls)
	}
}

func TestScopeVEXStatements_ExplicitCopiesHaveDistinctStableIDs(t *testing.T) {
	baseID := uuid.New()
	stmts := []models.VEXStatement{{VEXID: baseID, ProductRef: "app", ProductWide: true}}
	first := models.IngestionJob{TargetSBOMID: uuid.New().String()}
	second := models.IngestionJob{TargetSBOMID: uuid.New().String()}
	r := &fakeSBOMResolver{}
	a := scopeVEXStatements(context.Background(), r, first, stmts)
	b := scopeVEXStatements(context.Background(), r, second, stmts)
	retry := scopeVEXStatements(context.Background(), r, second, stmts)
	if a[0].VEXID == b[0].VEXID || b[0].VEXID != retry[0].VEXID {
		t.Fatalf("explicit scope IDs are not distinct and stable: %s %s %s", a[0].VEXID, b[0].VEXID, retry[0].VEXID)
	}
	if stmts[0].VEXID != baseID || a[0].ProductPURL != models.VEXProductWide {
		t.Fatal("scoping mutated the source or lost product-wide matching")
	}
}

func TestWithoutExistingVEXStatements(t *testing.T) {
	existing := models.VEXStatement{
		DocumentID: "doc", SBOMID: "target", ProductRef: "app", ProductPURL: "*",
		VulnID: "CVE-2024-0001", Status: "not_affected", Justification: "component_not_present",
		VEXTimestamp: time.UnixMilli(1234), ActionStatementTimestamp: time.Unix(0, 0),
	}
	cloned := existing
	cloned.VEXID = uuid.New()
	cloned.IngestedAt = time.Now()
	cloned.SourceFile = "clone.openvex.json"
	cloned.Cluster = "cluster"
	cloned.Namespace = "other-namespace"
	cloned.Project = "other-project"

	duplicate := existing
	duplicate.VEXID = uuid.New()
	duplicate.ActionStatementTimestamp = time.Time{}
	changed := duplicate
	changed.Status = "affected"
	other := duplicate
	other.VulnID = "CVE-2024-0002"

	got := withoutExistingVEXStatements([]models.VEXStatement{duplicate, changed, other}, []models.VEXStatement{cloned})
	if len(got) != 1 || got[0].VulnID != "CVE-2024-0002" {
		t.Fatalf("remaining statements = %+v, want unrelated statement only", got)
	}
	later := duplicate
	later.VEXTimestamp = existing.VEXTimestamp.Add(time.Hour)
	got = withoutExistingVEXStatements([]models.VEXStatement{later}, []models.VEXStatement{cloned})
	if len(got) != 0 {
		t.Fatal("a timestamp-only update must not change the existing decision")
	}
	newDocument := changed
	newDocument.DocumentID = "new-document"
	if got := withoutExistingVEXStatements([]models.VEXStatement{newDocument}, []models.VEXStatement{cloned}); len(got) != 1 {
		t.Fatal("a new document ID must allow a changed decision")
	}
	for _, timestamp := range []time.Time{
		time.Unix(1234, 0),
		time.Unix(1234, 123456789).In(time.FixedZone("offset", 7200)),
		time.Unix(1234, 123000000),
	} {
		incoming := duplicate
		incoming.VEXTimestamp = timestamp
		incoming.ActionStatementTimestamp = time.Unix(1234, 500000000)
		stored := cloned
		stored.VEXTimestamp = timestamp.UTC().Truncate(time.Second)
		stored.ActionStatementTimestamp = incoming.ActionStatementTimestamp.Truncate(time.Second)
		if got := withoutExistingVEXStatements([]models.VEXStatement{incoming}, []models.VEXStatement{stored}); len(got) != 0 {
			t.Fatalf("stored DateTime precision must deduplicate %s: %+v", timestamp, got)
		}
	}
	incoming := duplicate
	incoming.IngestedAt = time.Now()
	incoming.VEXTimestamp = incoming.IngestedAt
	if got := withoutExistingVEXStatements([]models.VEXStatement{incoming}, []models.VEXStatement{cloned}); len(got) != 0 {
		t.Fatal("an inferred timestamp must not create a duplicate on retry")
	}
}

func TestScopeVEXStatements_AutoResolve(t *testing.T) {
	stmts := []models.VEXStatement{
		{VEXID: uuid.New(), ProductRef: "https://github.com/example-org/example-app"},
		{VEXID: uuid.New(), ProductRef: "https://github.com/example-org/example-app"}, // repeated → cached
		{VEXID: uuid.New(), ProductRef: "pkg:oci/unknown@1"},                          // no match → global
	}
	r := &fakeSBOMResolver{byRef: map[string][]clickhouse.SBOMScopeTarget{
		"https://github.com/example-org/example-app": {{SBOMID: "22222222-2222-2222-2222-222222222222", Cluster: "c", Namespace: "n", Project: "p"}},
	}}

	stmts = scopeVEXStatements(context.Background(), r, models.IngestionJob{}, stmts)

	if stmts[0].SBOMID != "22222222-2222-2222-2222-222222222222" || stmts[1].SBOMID != stmts[0].SBOMID {
		t.Errorf("auto-resolve failed: %q / %q", stmts[0].SBOMID, stmts[1].SBOMID)
	}
	if stmts[2].SBOMID != "" {
		t.Errorf("unknown product must stay global, got %q", stmts[2].SBOMID)
	}
	// 1 call for the repo ref (cached on repeat) + up to 2 for the unknown
	// ref (raw + normalised retry is skipped for non-URL refs).
	if r.calls > 3 {
		t.Errorf("resolver called %d times, memoisation broken", r.calls)
	}
}

func TestScopeVEXStatements_NormalisedRepoRetry(t *testing.T) {
	// Product IRI in git+…@ref form; sboms.source_repo stores the
	// normalised https URL — the second lookup must hit.
	raw := "git+https://github.com/example-org/example-app.git@v1.2.3"
	norm := "https://github.com/example-org/example-app"
	stmts := []models.VEXStatement{{VEXID: uuid.New(), ProductRef: raw}}
	r := &fakeSBOMResolver{byRef: map[string][]clickhouse.SBOMScopeTarget{
		norm: {{SBOMID: "33333333-3333-3333-3333-333333333333"}},
	}}

	stmts = scopeVEXStatements(context.Background(), r, models.IngestionJob{}, stmts)

	if stmts[0].SBOMID != "33333333-3333-3333-3333-333333333333" {
		t.Errorf("normalised retry failed, sbom_id = %q", stmts[0].SBOMID)
	}
}

func TestScopeVEXStatements_MultipleMatchingSBOMCopies(t *testing.T) {
	const sbomA, sbomB = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa", "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"
	baseID := uuid.New()
	stmts := []models.VEXStatement{{
		VEXID:       baseID,
		ProductRef:  "https://github.com/example-org/example-app",
		ProductPURL: "https://github.com/example-org/example-app",
		ProductWide: true,
		VulnID:      "CVE-2024-0001",
	}}
	r := &fakeSBOMResolver{byRef: map[string][]clickhouse.SBOMScopeTarget{
		"https://github.com/example-org/example-app": {
			{SBOMID: sbomA, Cluster: "prod-a", Namespace: "team-a", Project: "app-a"},
			{SBOMID: sbomB, Cluster: "prod-b", Namespace: "team-b", Project: "app-b"},
		},
	}}

	got := scopeVEXStatements(context.Background(), r, models.IngestionJob{}, stmts)
	if len(got) != 2 {
		t.Fatalf("expected 2 scoped statements, got %d", len(got))
	}
	if got[0].SBOMID != sbomA || got[0].Project != "app-a" || got[0].ProductPURL != models.VEXProductWide {
		t.Errorf("first copy mismatch: %+v", got[0])
	}
	if got[1].SBOMID != sbomB || got[1].Project != "app-b" || got[1].ProductPURL != models.VEXProductWide {
		t.Errorf("second copy mismatch: %+v", got[1])
	}
	if got[0].VEXID == got[1].VEXID || got[0].VEXID == baseID || got[1].VEXID == baseID {
		t.Errorf("expected distinct per-SBOM VEXIDs, got %s and %s (base %s)", got[0].VEXID, got[1].VEXID, baseID)
	}
}

type reachabilityBatchCall struct {
	sbomIDs []string
	vulnID  string
	purl    string
}

type fakeReachabilityBatchApplier struct {
	calls []reachabilityBatchCall
}

func (f *fakeReachabilityBatchApplier) ApplyVEXReachabilityBatch(_ context.Context, sbomIDs []string, vulnID, purl, _, _, _ string, _ time.Time) error {
	f.calls = append(f.calls, reachabilityBatchCall{sbomIDs: sbomIDs, vulnID: vulnID, purl: purl})
	return nil
}

func TestApplyVEXReachabilityStatements_BatchesByStatement(t *testing.T) {
	ts := time.Now().UTC()
	stmts := []models.VEXStatement{
		{SBOMID: "sbom-1", VulnID: "CVE-1", ProductPURL: "*", Status: "not_affected", Justification: "vulnerable_code_not_in_execute_path", DocumentID: "doc-1", VEXTimestamp: ts},
		{SBOMID: "sbom-2", VulnID: "CVE-1", ProductPURL: "*", Status: "not_affected", Justification: "vulnerable_code_not_in_execute_path", DocumentID: "doc-1", VEXTimestamp: ts},
		{SBOMID: "", VulnID: "CVE-1", ProductPURL: "*", Status: "not_affected", Justification: "vulnerable_code_not_in_execute_path", DocumentID: "doc-1", VEXTimestamp: ts},
		{SBOMID: "sbom-1", VulnID: "CVE-2", ProductPURL: "pkg:generic/foo@1", Status: "not_affected", Justification: "component_not_present", DocumentID: "doc-1", VEXTimestamp: ts},
		{SBOMID: "sbom-1", VulnID: "CVE-3", ProductPURL: "pkg:generic/bar@1", Status: "affected", DocumentID: "doc-1", VEXTimestamp: ts},
	}

	applier := &fakeReachabilityBatchApplier{}
	applyVEXReachabilityStatements(context.Background(), applier, stmts)

	if len(applier.calls) != 1 || applier.calls[0].vulnID != "CVE-1" || len(applier.calls[0].sbomIDs) != 2 ||
		applier.calls[0].sbomIDs[0] != "sbom-1" || applier.calls[0].sbomIDs[1] != "sbom-2" {
		t.Fatalf("expected 1 batched reachability call across [sbom-1, sbom-2] for CVE-1, got %+v", applier.calls)
	}
}
