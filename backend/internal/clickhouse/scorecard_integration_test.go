package clickhouse

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/seebom-labs/bomhort/backend/internal/scorecard"
	"github.com/seebom-labs/bomhort/backend/pkg/dto"
	"github.com/seebom-labs/bomhort/backend/pkg/models"
)

// TestScorecardSeeded runs the Scorecard store and read queries against
// seeded data: the cve-refresher's ScorecardRepos, ScorecardFetchedAt and
// InsertScorecardResults, and the gateway's QueryPackageScorecard, before and
// after results are stored. TestQueriesExecute does not reach them, and
// QueryPackageScorecard reads scorecard_results only for a package that maps
// to a repository.
//
// Writes to sboms, sbom_packages and scorecard_results under random owner
// names, so run it only against a disposable database. Skipped unless
// CLICKHOUSE_HOST is set.
func TestScorecardSeeded(t *testing.T) {
	c := testClient(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	owner := "bomhort-it-" + strings.ReplaceAll(uuid.NewString()[:8], "-", "")
	scored := owner + "/scored"
	missing := owner + "/no-scorecard"
	unfetched := owner + "/unfetched"
	pkgScored, pkgMissing, pkgUnfetched, pkgNPM := owner+"-scored", owner+"-missing", owner+"-unfetched", owner+"-npm"

	sbomID := uuid.New()
	if err := c.InsertSBOM(ctx, &models.SBOM{
		IngestedAt:   time.Now(),
		SBOMID:       sbomID,
		SourceFile:   "integration-test/scorecard.spdx.json",
		SPDXVersion:  "SPDX-2.3",
		DocumentName: owner + "-project",
		SHA256Hash:   uuid.NewString(),
		CreationDate: time.Now(),
	}); err != nil {
		t.Fatalf("InsertSBOM: %v", err)
	}
	if err := c.InsertSBOMPackages(ctx, &models.SBOMPackages{
		IngestedAt:      time.Now(),
		SBOMID:          sbomID,
		SourceFile:      "integration-test/scorecard.spdx.json",
		PackageSPDXIDs:  []string{"SPDXRef-0", "SPDXRef-1", "SPDXRef-2", "SPDXRef-3"},
		PackageNames:    []string{pkgScored, pkgMissing, pkgUnfetched, pkgNPM},
		PackageVersions: []string{"1.2.3", "1.0.0", "0.1.0", "1.0.0"},
		PackagePURLs: []string{
			// Mixed case and a subpath: mapped to the lowercase repo key.
			"pkg:golang/github.com/" + strings.ToUpper(owner[:1]) + owner[1:] + "/scored/sub@v1.2.3",
			"pkg:github/" + missing + "@v1.0.0",
			"pkg:golang/github.com/" + unfetched + "@v0.1.0",
			"pkg:npm/" + pkgNPM + "@1.0.0",
		},
		PackageLicenses: []string{"MIT", "MIT", "MIT", "MIT"},
		PackageDepths:   []uint16{1, 1, 1, 1},
	}); err != nil {
		t.Fatalf("InsertSBOMPackages: %v", err)
	}

	repos, err := c.ScorecardRepos(ctx)
	if err != nil {
		t.Fatalf("ScorecardRepos: %v", err)
	}
	for _, want := range []string{scored, missing, unfetched} {
		if !slices.Contains(repos, want) {
			t.Errorf("ScorecardRepos lacks %s", want)
		}
	}

	before, err := c.QueryPackageScorecard(ctx, pkgScored)
	if err != nil || before.Status != dto.ScorecardNotFetched || before.Repo != scored {
		t.Fatalf("before the refresher = %+v, %v; want not-fetched for %s", before, err, scored)
	}

	fetchedAt := time.Now().UTC().Truncate(time.Second)
	date := time.Date(2026, 11, 30, 0, 0, 0, 0, time.UTC)
	if err := c.InsertScorecardResults(ctx, []scorecard.Result{
		{
			Repo: scored, Status: scorecard.StatusOK, Source: scorecard.SourceDepsDev, Score: 6.5,
			Checks: []scorecard.Check{
				{Name: "Maintained", Score: 10, Reason: "30 commit(s) in the last 90 days"},
				{Name: "Packaging", Score: -1, Reason: "packaging workflow not detected"},
			},
			Date: date, Version: "v5.0.0", FetchedAt: fetchedAt,
		},
		{Repo: missing, Status: scorecard.StatusNotFound, Source: scorecard.SourceScorecardAPI, FetchedAt: fetchedAt},
	}); err != nil {
		t.Fatalf("InsertScorecardResults: %v", err)
	}

	at, err := c.ScorecardFetchedAt(ctx)
	if err != nil {
		t.Fatalf("ScorecardFetchedAt: %v", err)
	}
	for _, repo := range []string{scored, missing} {
		if !at[repo].Equal(fetchedAt) {
			t.Errorf("fetched_at of %s = %v, want %v", repo, at[repo], fetchedAt)
		}
	}
	if _, ok := at[unfetched]; ok {
		t.Errorf("ScorecardFetchedAt has %s, which was never stored", unfetched)
	}

	got, err := c.QueryPackageScorecard(ctx, pkgScored)
	if err != nil {
		t.Fatalf("QueryPackageScorecard(%s): %v", pkgScored, err)
	}
	want := &dto.PackageScorecardResponse{
		PackageName: pkgScored, Status: dto.ScorecardOK, Repo: scored, Score: 6.5,
		Date: "2026-11-30", Source: scorecard.SourceDepsDev, Version: "v5.0.0",
		FetchedAt: fetchedAt.Format(time.RFC3339),
		Checks: []dto.ScorecardCheck{
			{Name: "Maintained", Score: 10, Reason: "30 commit(s) in the last 90 days"},
			{Name: "Packaging", Score: -1, Reason: "packaging workflow not detected"},
		},
	}
	if got.PackageName != want.PackageName || got.Status != want.Status || got.Repo != want.Repo ||
		got.Score != want.Score || got.Date != want.Date || got.Source != want.Source ||
		got.Version != want.Version || got.FetchedAt != want.FetchedAt || !slices.Equal(got.Checks, want.Checks) {
		t.Errorf("scored package = %+v, want %+v", got, want)
	}

	for name, wantStatus := range map[string]string{
		pkgMissing:   dto.ScorecardNotFound,
		pkgUnfetched: dto.ScorecardNotFetched,
		pkgNPM:       dto.ScorecardNotApplicable,
	} {
		resp, err := c.QueryPackageScorecard(ctx, name)
		if err != nil || resp.Status != wantStatus {
			t.Errorf("QueryPackageScorecard(%s) = %+v, %v; want status %s", name, resp, err, wantStatus)
		}
	}
}
