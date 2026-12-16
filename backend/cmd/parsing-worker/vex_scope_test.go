package main

import (
	"context"
	"reflect"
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

	stmts, unresolved := scopeVEXStatements(context.Background(), r, job, stmts)
	if len(unresolved) != 0 {
		t.Errorf("unresolved = %v, want none with an explicit mapping", unresolved)
	}

	for i, s := range stmts {
		if s.SBOMID != job.TargetSBOMID {
			t.Errorf("statement %d: sbom_id = %q, want explicit mapping", i, s.SBOMID)
		}
	}
	if r.calls != 0 {
		t.Errorf("resolver called %d times despite explicit mapping", r.calls)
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

	stmts, unresolved := scopeVEXStatements(context.Background(), r, models.IngestionJob{}, stmts)

	if !reflect.DeepEqual(unresolved, []string{"pkg:oci/unknown@1"}) {
		t.Errorf("unresolved = %v, want only the unknown product", unresolved)
	}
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

	stmts, _ = scopeVEXStatements(context.Background(), r, models.IngestionJob{}, stmts)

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

	got, _ := scopeVEXStatements(context.Background(), r, models.IngestionJob{}, stmts)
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

// Unresolved refs are returned once each and in a stable order, whatever the
// statement order: the ingest logs one warning per product, not per statement.
func TestScopeVEXStatements_UnresolvedSortedAndDeduplicated(t *testing.T) {
	stmts := []models.VEXStatement{
		{ProductRef: "pkg:oci/zeta@1"},
		{ProductRef: "pkg:oci/alpha@1"},
		{ProductRef: "pkg:oci/zeta@1"},
		{ProductRef: ""}, // no product: skipped, not reported
	}

	_, unresolved := scopeVEXStatements(context.Background(), &fakeSBOMResolver{}, models.IngestionJob{}, stmts)

	if want := []string{"pkg:oci/alpha@1", "pkg:oci/zeta@1"}; !reflect.DeepEqual(unresolved, want) {
		t.Errorf("unresolved = %v, want %v", unresolved, want)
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
