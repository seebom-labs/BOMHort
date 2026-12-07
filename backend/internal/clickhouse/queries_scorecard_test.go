package clickhouse

import (
	"testing"
	"time"

	"github.com/seebom-labs/bomhort/backend/internal/scorecard"
	"github.com/seebom-labs/bomhort/backend/pkg/dto"
)

// The API statuses for stored rows must be the values the refresher writes.
func TestScorecardStatusesMatchStoredValues(t *testing.T) {
	if dto.ScorecardOK != scorecard.StatusOK || dto.ScorecardNotFound != scorecard.StatusNotFound {
		t.Errorf("dto statuses %q/%q differ from stored %q/%q",
			dto.ScorecardOK, dto.ScorecardNotFound, scorecard.StatusOK, scorecard.StatusNotFound)
	}
}

func TestPackageScorecard(t *testing.T) {
	fetched := time.Date(2026, 12, 7, 10, 30, 0, 0, time.UTC)
	ok := scorecard.Result{
		Repo: "gorilla/websocket", Status: scorecard.StatusOK, Source: scorecard.SourceDepsDev,
		Score: 3.9, Date: time.Date(2026, 8, 24, 0, 0, 0, 0, time.UTC), Version: "v5.5.1", FetchedAt: fetched,
		Checks: []scorecard.Check{{Name: "Code-Review", Score: 2, Reason: "Found 6/27 approved changesets"}, {Name: "SAST", Score: -1}},
	}
	missing := scorecard.Result{Repo: "acme/a", Status: scorecard.StatusNotFound, FetchedAt: fetched}

	t.Run("no GitHub repository", func(t *testing.T) {
		got := packageScorecard("lodash", nil, nil)
		if got.Status != dto.ScorecardNotApplicable || got.Repo != "" || got.Checks == nil {
			t.Errorf("got %+v, want not-applicable with an empty (non-nil) check list", got)
		}
	})

	t.Run("repository not fetched yet", func(t *testing.T) {
		got := packageScorecard("github.com/acme/a", []string{"acme/a"}, nil)
		if got.Status != dto.ScorecardNotFetched || got.Repo != "acme/a" || got.FetchedAt != "" {
			t.Errorf("got %+v, want not-fetched for acme/a", got)
		}
	})

	t.Run("no Scorecard upstream", func(t *testing.T) {
		got := packageScorecard("github.com/acme/a", []string{"acme/a"}, []scorecard.Result{missing})
		if got.Status != dto.ScorecardNotFound || got.Score != 0 || len(got.Checks) != 0 || got.FetchedAt != "2026-12-07T10:30:00Z" {
			t.Errorf("got %+v, want not-found with fetch time and no score", got)
		}
	})

	t.Run("scorecard", func(t *testing.T) {
		got := packageScorecard("github.com/gorilla/websocket", []string{"gorilla/websocket"}, []scorecard.Result{ok})
		want := dto.PackageScorecardResponse{
			PackageName: "github.com/gorilla/websocket", Status: dto.ScorecardOK, Repo: "gorilla/websocket",
			Score: 3.9, Date: "2026-08-24", Source: scorecard.SourceDepsDev, Version: "v5.5.1",
			FetchedAt: "2026-12-07T10:30:00Z",
		}
		if got.PackageName != want.PackageName || got.Status != want.Status || got.Repo != want.Repo ||
			got.Score != want.Score || got.Date != want.Date || got.Source != want.Source ||
			got.Version != want.Version || got.FetchedAt != want.FetchedAt {
			t.Errorf("got %+v, want %+v", got, want)
		}
		if len(got.Checks) != 2 || got.Checks[0] != (dto.ScorecardCheck{Name: "Code-Review", Score: 2, Reason: "Found 6/27 approved changesets"}) || got.Checks[1].Score != -1 {
			t.Errorf("checks = %+v", got.Checks)
		}
	})

	t.Run("a repository with a Scorecard wins", func(t *testing.T) {
		// acme/a sorts first but has no Scorecard.
		got := packageScorecard("x", []string{"acme/a", "gorilla/websocket"}, []scorecard.Result{missing, ok})
		if got.Repo != "gorilla/websocket" || got.Status != dto.ScorecardOK {
			t.Errorf("got %s/%s, want gorilla/websocket/ok", got.Repo, got.Status)
		}
	})
}
