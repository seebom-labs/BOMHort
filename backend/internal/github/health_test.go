package github

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// weekJSON renders one stats/contributors week entry.
func weekJSON(week time.Time, commits int) string {
	return fmt.Sprintf(`{"w":%d,"a":%d,"d":0,"c":%d}`, week.Unix(), commits*10, commits)
}

// healthServer serves the four GitHub endpoints FetchMaintainerMetrics
// calls, with stats weeks relative to now so the 6 and 12 month windows
// are exercised regardless of when the test runs.
func healthServer(t *testing.T) *httptest.Server {
	t.Helper()
	now := time.Now().UTC()
	recent := now.AddDate(0, -1, 0)
	monthsAgo := func(m int) time.Time { return now.AddDate(0, -m, 0) }
	stats := "[" +
		`{"author":{"login":"solo"},"total":90,"weeks":[` + weekJSON(recent, 40) + `,` + weekJSON(monthsAgo(14), 50) + `]},` +
		`{"author":{"login":"second"},"total":5,"weeks":[` + weekJSON(recent, 5) + `]},` +
		`{"author":{"login":"old"},"total":100,"weeks":[` + weekJSON(monthsAgo(14), 100) + `]}` +
		`]`
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasSuffix(r.URL.Path, "/contributors") && r.URL.Query().Get("per_page") == "100":
			_, _ = w.Write([]byte(`[{"login":"solo","contributions":90},{"login":"second","contributions":5},{"login":"old","contributions":100}]`))
		case strings.HasSuffix(r.URL.Path, "/stats/contributors"):
			_, _ = w.Write([]byte(stats))
		case strings.HasSuffix(r.URL.Path, "/releases/latest"):
			_, _ = w.Write([]byte(`{"published_at":"2026-10-01T00:00:00Z"}`))
		case r.URL.Path == "/repos/test-org/test-repo":
			_, _ = w.Write([]byte(`{"archived":false,"fork":false,"pushed_at":"2026-11-01T00:00:00Z","stargazers_count":42}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
}

func TestFetchMaintainerMetrics_HappyPath(t *testing.T) {
	server := healthServer(t)
	defer server.Close()
	r := newTestResolverWithServer(server)

	m, err := r.FetchMaintainerMetrics(context.Background(), "test-org", "test-repo")
	if err != nil {
		t.Fatalf("FetchMaintainerMetrics: %v", err)
	}
	if m == nil {
		t.Fatal("metrics nil")
	}
	if m.RepoURL != "https://github.com/test-org/test-repo" {
		t.Errorf("RepoURL=%q", m.RepoURL)
	}
	if m.TotalContributors != 3 {
		t.Errorf("TotalContributors=%d want 3", m.TotalContributors)
	}
	// solo and second committed in the last 6 months; old did not.
	if m.ActiveContributors != 2 {
		t.Errorf("ActiveContributors=%d want 2", m.ActiveContributors)
	}
	if m.LotteryFactor != 2 {
		t.Errorf("LotteryFactor=%d want 2", m.LotteryFactor)
	}
	// Last 12 months: solo 40, second 5; the 14-month weeks are excluded.
	wantTop := 40.0 * 100 / 45
	if m.TopContributorPct < wantTop-0.01 || m.TopContributorPct > wantTop+0.01 {
		t.Errorf("TopContributorPct=%f want %f", m.TopContributorPct, wantTop)
	}
	if m.CommitFrequency < 3.74 || m.CommitFrequency > 3.76 {
		t.Errorf("CommitFrequency=%f want 45/12=3.75", m.CommitFrequency)
	}
	if m.LastReleaseDate.Year() != 2026 || m.LastReleaseDate.Month() != time.October {
		t.Errorf("LastReleaseDate=%v", m.LastReleaseDate)
	}
	if m.IsArchived {
		t.Error("IsArchived=true want false")
	}
	flags := m.RiskFlags(time.Now().UTC())
	if len(flags) != 1 || flags[0] != RiskFlagBusFactor1 {
		t.Errorf("RiskFlags=%v want [bus_factor_1]", flags)
	}
}

func TestFetchMaintainerMetrics_Stats202ThenUnavailable(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/stats/contributors"):
			w.WriteHeader(http.StatusAccepted)
		case strings.HasSuffix(r.URL.Path, "/contributors"):
			_, _ = w.Write([]byte(`[{"login":"a","contributions":1}]`))
		case strings.HasSuffix(r.URL.Path, "/releases/latest"):
			w.WriteHeader(http.StatusNotFound)
		default:
			_, _ = w.Write([]byte(`{"archived":true,"pushed_at":"2020-01-01T00:00:00Z"}`))
		}
	}))
	defer server.Close()
	r := newTestResolverWithServer(server)

	_, err := r.FetchMaintainerMetrics(context.Background(), "test-org", "test-repo")
	if err == nil || !strings.Contains(err.Error(), "stats unavailable") {
		t.Fatalf("err=%v want stats unavailable", err)
	}
}

func TestFetchMaintainerMetrics_NoReleasesIsNotAnError(t *testing.T) {
	now := time.Now().UTC()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/stats/contributors"):
			_, _ = w.Write([]byte(`[{"author":{"login":"a"},"total":3,"weeks":[` + weekJSON(now, 3) + `]}]`))
		case strings.HasSuffix(r.URL.Path, "/contributors"):
			_, _ = w.Write([]byte(`[{"login":"a","contributions":3}]`))
		case strings.HasSuffix(r.URL.Path, "/releases/latest"):
			w.WriteHeader(http.StatusNotFound)
		default:
			_, _ = w.Write([]byte(`{"archived":false,"pushed_at":"2026-01-01T00:00:00Z"}`))
		}
	}))
	defer server.Close()
	r := newTestResolverWithServer(server)

	m, err := r.FetchMaintainerMetrics(context.Background(), "test-org", "test-repo")
	if err != nil {
		t.Fatalf("FetchMaintainerMetrics: %v", err)
	}
	if !m.LastReleaseDate.IsZero() {
		t.Errorf("LastReleaseDate=%v want zero", m.LastReleaseDate)
	}
	found := false
	for _, f := range m.RiskFlags(time.Now().UTC()) {
		if f == RiskFlagNoReleases {
			found = true
		}
	}
	if !found {
		t.Errorf("RiskFlags=%v want no_releases", m.RiskFlags(time.Now().UTC()))
	}
	if m.LotteryFactor != 1 {
		t.Errorf("LotteryFactor=%d want 1", m.LotteryFactor)
	}
}

func TestFetchMaintainerMetrics_RepoNotFoundSkips(t *testing.T) {
	server := httptest.NewServer(http.NotFoundHandler())
	defer server.Close()
	r := newTestResolverWithServer(server)

	m, err := r.FetchMaintainerMetrics(context.Background(), "test-org", "test-repo")
	if err != nil || m != nil {
		t.Fatalf("m=%v err=%v want nil,nil", m, err)
	}
}

func TestFetchMaintainerMetrics_InvalidOwnerRepoSkips(t *testing.T) {
	hits := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()
	r := newTestResolverWithServer(server)

	m, err := r.FetchMaintainerMetrics(context.Background(), "bad owner", "../repo")
	if err != nil || m != nil {
		t.Fatalf("m=%v err=%v want nil,nil", m, err)
	}
	if hits != 0 {
		t.Fatalf("server hits=%d want 0", hits)
	}
}

func TestLotteryFactorFor(t *testing.T) {
	cases := []struct {
		active int
		want   int
	}{
		{0, 1}, {1, 1}, {2, 2}, {3, 3}, {4, 3}, {5, 4}, {9, 4}, {10, 5}, {250, 5},
	}
	for _, c := range cases {
		if got := LotteryFactorFor(c.active); got != c.want {
			t.Errorf("LotteryFactorFor(%d)=%d want %d", c.active, got, c.want)
		}
	}
}

func TestRiskFlags(t *testing.T) {
	now := time.Date(2026, 12, 12, 0, 0, 0, 0, time.UTC)
	m := MaintainerMetrics{
		TopContributorPct: 95,
		LastCommitDate:    now.AddDate(-2, 0, 0),
		IsArchived:        true,
	}
	got := strings.Join(m.RiskFlags(now), ",")
	want := "bus_factor_1,stale,archived,no_releases"
	if got != want {
		t.Errorf("RiskFlags=%q want %q", got, want)
	}

	healthy := MaintainerMetrics{
		TopContributorPct: 20,
		LastCommitDate:    now.AddDate(0, -1, 0),
		LastReleaseDate:   now.AddDate(0, -2, 0),
	}
	if flags := healthy.RiskFlags(now); len(flags) != 0 {
		t.Errorf("healthy RiskFlags=%v want none", flags)
	}
}

func TestParseGitHubNextLink(t *testing.T) {
	header := `<https://api.github.com/repos/o/r/contributors?page=2>; rel="next", <https://api.github.com/repos/o/r/contributors?page=4>; rel="last"`
	if got := parseGitHubNextLink(header); !strings.Contains(got, "page=2") {
		t.Errorf("next=%q", got)
	}
	if got := parseGitHubNextLink(""); got != "" {
		t.Errorf("empty header next=%q want empty", got)
	}
}
