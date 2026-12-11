package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/seebom-labs/bomhort/backend/pkg/dto"
)

type fakeLotteryFactorQuerier struct {
	called    bool
	threshold uint8
	sortBy    string
	err       error
}

func (f *fakeLotteryFactorQuerier) QueryLotteryFactor(_ context.Context, threshold uint8, sortBy string) (*dto.LotteryFactorResponse, error) {
	f.called = true
	f.threshold = threshold
	f.sortBy = sortBy
	if f.err != nil {
		return nil, f.err
	}
	return &dto.LotteryFactorResponse{
		AtRiskPackages: []dto.LotteryFactorItem{{
			PackageName:       "github.com/example/critical-lib",
			RepoURL:           "https://github.com/example/critical-lib",
			LotteryFactor:     1,
			ActiveMaintainers: 1,
			TopContributorPct: 95.2,
			LastCommit:        "2025-08-14",
			UsedByProjects:    23,
			RiskFlags:         []string{"bus_factor_1", "stale"},
		}},
		Summary: dto.LotteryFactorSummary{
			TotalPackagesAnalyzed: 1500,
			LotteryFactor1:        45,
			LotteryFactor2:        120,
			ArchivedDependencies:  8,
			StaleDependencies:     34,
		},
	}, nil
}

func serveLotteryFactor(q *fakeLotteryFactorQuerier, target string) *httptest.ResponseRecorder {
	h := lotteryFactorHandler(q)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, target, nil))
	return rec
}

func TestLotteryFactorHandlerDefaults(t *testing.T) {
	q := &fakeLotteryFactorQuerier{}
	rec := serveLotteryFactor(q, "/api/v1/stats/lottery-factor")
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	if !q.called || q.threshold != 2 || q.sortBy != "lottery_factor" {
		t.Fatalf("called=%v threshold=%d sortBy=%q", q.called, q.threshold, q.sortBy)
	}
	var resp dto.LotteryFactorResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(resp.AtRiskPackages) != 1 || resp.AtRiskPackages[0].LotteryFactor != 1 {
		t.Fatalf("unexpected items: %+v", resp.AtRiskPackages)
	}
	if resp.Summary.TotalPackagesAnalyzed != 1500 || resp.Summary.LotteryFactor1 != 45 {
		t.Fatalf("unexpected summary: %+v", resp.Summary)
	}
}

func TestLotteryFactorHandlerParams(t *testing.T) {
	q := &fakeLotteryFactorQuerier{}
	rec := serveLotteryFactor(q, "/api/v1/stats/lottery-factor?threshold=1&sort_by=used_by_projects")
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	if q.threshold != 1 || q.sortBy != "used_by_projects" {
		t.Fatalf("threshold=%d sortBy=%q", q.threshold, q.sortBy)
	}
}

func TestLotteryFactorHandlerBadParams(t *testing.T) {
	for _, target := range []string{
		"/api/v1/stats/lottery-factor?threshold=0",
		"/api/v1/stats/lottery-factor?threshold=6",
		"/api/v1/stats/lottery-factor?threshold=abc",
		"/api/v1/stats/lottery-factor?sort_by=name",
		"/api/v1/stats/lottery-factor?sort_by=lottery-factor",
	} {
		q := &fakeLotteryFactorQuerier{}
		rec := serveLotteryFactor(q, target)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("%s status=%d want 400", target, rec.Code)
		}
		if q.called {
			t.Fatalf("%s querier called on bad params", target)
		}
	}
}

func TestLotteryFactorHandlerQueryError(t *testing.T) {
	q := &fakeLotteryFactorQuerier{err: errors.New("db down")}
	rec := serveLotteryFactor(q, "/api/v1/stats/lottery-factor")
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status=%d want 500", rec.Code)
	}
}
