package scorecard

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	json "github.com/goccy/go-json"

	"github.com/seebom-labs/bomhort/backend/internal/ratelimit"
)

var testNow = time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)

// fakeAPIs serves a deps.dev projectbatch and an api.scorecard.dev endpoint
// and records what each was asked.
type fakeAPIs struct {
	mu sync.Mutex
	// depsDev maps a project id to its response item ("" = unknown project).
	depsDev       map[string]string
	depsDevStatus int
	// pageSize splits deps.dev answers into pages of this many items.
	pageSize int
	// scorecard maps "owner/repo" to a body; a missing repo is a 404.
	scorecard       map[string]string
	scorecardStatus map[string]int

	batchCalls     int
	scorecardCalls []string
}

func (f *fakeAPIs) server(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v3alpha/projectbatch", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.batchCalls++
		if f.depsDevStatus != 0 {
			w.WriteHeader(f.depsDevStatus)
			return
		}
		var req projectBatchRequest
		body, _ := io.ReadAll(r.Body)
		if err := json.Unmarshal(body, &req); err != nil {
			t.Errorf("deps.dev request: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		start := 0
		if req.PageToken != "" {
			start = len(req.PageToken)
		}
		end := len(req.Requests)
		if f.pageSize > 0 {
			end = min(start+f.pageSize, len(req.Requests))
		}
		items := make([]string, 0, end-start)
		for _, rq := range req.Requests[start:end] {
			id := rq.ProjectKey.ID
			item := `{"request":{"projectKey":{"id":"` + id + `"}}`
			if p := f.depsDev[id]; p != "" {
				item += `,"project":` + p
			}
			items = append(items, item+"}")
		}
		next := ""
		if end < len(req.Requests) {
			next = strings.Repeat("x", end)
		}
		_, _ = io.WriteString(w, `{"responses":[`+strings.Join(items, ",")+`],"nextPageToken":"`+next+`"}`)
	})
	mux.HandleFunc("GET /projects/github.com/{owner}/{repo}", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		key := r.PathValue("owner") + "/" + r.PathValue("repo")
		f.scorecardCalls = append(f.scorecardCalls, key)
		if s := f.scorecardStatus[key]; s != 0 {
			w.WriteHeader(s)
			return
		}
		body, ok := f.scorecard[key]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_, _ = io.WriteString(w, body)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func newTestClient(srv *httptest.Server) *Client {
	c := NewClientWithURLs(srv.URL, srv.URL)
	c.limiter = ratelimit.NewTokenBucket(1000, 1000)
	return c
}

const depsDevProject = `{"scorecard":{"date":"2026-08-24T00:00:00Z","overallScore":3.9,
	"scorecard":{"version":"v5.5.1"},
	"checks":[
		{"name":"Code-Review","score":2,"reason":"Found 6/27 approved changesets"},
		{"name":"Branch-Protection","score":-1,"reason":"internal error"},
		{"name":"Bogus","score":42,"reason":"out of range"},
		{"name":"","score":5}
	]}}`

const scorecardAPIBody = `{"date":"2026-11-30","repo":{"name":"github.com/acme/fallback"},
	"scorecard":{"version":"v5.7.0"},"score":7.25,
	"checks":[{"name":"Maintained","score":10,"reason":"30 commits"}]}`

func TestFetchDepsDevThenFallback(t *testing.T) {
	f := &fakeAPIs{
		depsDev: map[string]string{
			"github.com/gorilla/websocket": depsDevProject,
			// Known to deps.dev, but without a Scorecard.
			"github.com/acme/fallback": `{"starsCount":3}`,
		},
		scorecard: map[string]string{"acme/fallback": scorecardAPIBody},
	}
	srv := f.server(t)
	got, err := newTestClient(srv).Fetch(context.Background(), []string{"gorilla/websocket", "acme/fallback", "acme/none"}, testNow)
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}

	ws := got["gorilla/websocket"]
	if ws.Status != StatusOK || ws.Source != SourceDepsDev || ws.Score != 3.9 || ws.Version != "v5.5.1" {
		t.Errorf("gorilla/websocket = %+v", ws)
	}
	if want := time.Date(2026, 8, 24, 0, 0, 0, 0, time.UTC); !ws.Date.Equal(want) {
		t.Errorf("date = %v, want %v", ws.Date, want)
	}
	if !ws.FetchedAt.Equal(testNow) {
		t.Errorf("fetched_at = %v, want %v", ws.FetchedAt, testNow)
	}
	wantChecks := []Check{
		{Name: "Code-Review", Score: 2, Reason: "Found 6/27 approved changesets"},
		{Name: "Branch-Protection", Score: -1, Reason: "internal error"},
	}
	if len(ws.Checks) != len(wantChecks) {
		t.Fatalf("checks = %+v, want %+v (out-of-range and unnamed checks dropped)", ws.Checks, wantChecks)
	}
	for i := range wantChecks {
		if ws.Checks[i] != wantChecks[i] {
			t.Errorf("check %d = %+v, want %+v", i, ws.Checks[i], wantChecks[i])
		}
	}

	fb := got["acme/fallback"]
	if fb.Status != StatusOK || fb.Source != SourceScorecardAPI || fb.Score != 7.25 {
		t.Errorf("acme/fallback = %+v", fb)
	}
	if want := time.Date(2026, 11, 30, 0, 0, 0, 0, time.UTC); !fb.Date.Equal(want) {
		t.Errorf("fallback date = %v, want %v", fb.Date, want)
	}

	if none := got["acme/none"]; none.Status != StatusNotFound || none.Source != "" {
		t.Errorf("acme/none = %+v, want not-found", none)
	}

	// Only the two repositories without a deps.dev Scorecard go to the
	// per-repository API.
	if len(f.scorecardCalls) != 2 {
		t.Errorf("api.scorecard.dev calls = %v, want 2", f.scorecardCalls)
	}
}

// A failed lookup is left out, so the caller retries it instead of storing
// "no Scorecard" for a repository that may well have one.
func TestFetchTransientFailuresAreNotAnswers(t *testing.T) {
	f := &fakeAPIs{
		depsDev:         map[string]string{},
		scorecardStatus: map[string]int{"acme/busy": http.StatusTooManyRequests, "acme/down": http.StatusBadGateway},
		scorecard:       map[string]string{"acme/garbage": `{"date":"2026-11-30","score":11}`},
	}
	srv := f.server(t)
	got, err := newTestClient(srv).Fetch(context.Background(), []string{"acme/busy", "acme/down", "acme/garbage", "acme/missing"}, testNow)
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	for _, repo := range []string{"acme/busy", "acme/down", "acme/garbage"} {
		if r, ok := got[repo]; ok {
			t.Errorf("%s = %+v, want no answer", repo, r)
		}
	}
	if got["acme/missing"].Status != StatusNotFound {
		t.Errorf("acme/missing = %+v, want not-found (404)", got["acme/missing"])
	}
}

// When deps.dev itself fails, the batch is retried later instead of being
// sent to api.scorecard.dev one repository at a time.
func TestFetchDepsDevOutageSkipsFallback(t *testing.T) {
	f := &fakeAPIs{depsDevStatus: http.StatusServiceUnavailable, scorecard: map[string]string{"acme/fallback": scorecardAPIBody}}
	srv := f.server(t)
	got, err := newTestClient(srv).Fetch(context.Background(), []string{"acme/fallback"}, testNow)
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	if len(got) != 0 {
		t.Errorf("got %+v, want no answers", got)
	}
	if len(f.scorecardCalls) != 0 {
		t.Errorf("api.scorecard.dev called %v during a deps.dev outage", f.scorecardCalls)
	}
}

func TestFetchBatchesAndPages(t *testing.T) {
	repos := make([]string, 0, batchSize+5)
	depsDev := map[string]string{}
	for i := range batchSize + 5 {
		repo := "acme/r" + strings.Repeat("a", i+1)
		repos = append(repos, repo)
		depsDev[projectID(repo)] = depsDevProject
	}
	f := &fakeAPIs{depsDev: depsDev, pageSize: 30}
	srv := f.server(t)
	got, err := newTestClient(srv).Fetch(context.Background(), repos, testNow)
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	if len(got) != len(repos) {
		t.Errorf("answers = %d, want %d", len(got), len(repos))
	}
	// 100 repositories in pages of 30 is 4 calls, the 5 left over 1 more.
	if f.batchCalls != 5 {
		t.Errorf("batch calls = %d, want 5", f.batchCalls)
	}
	if len(f.scorecardCalls) != 0 {
		t.Errorf("fallback calls = %v, want none", f.scorecardCalls)
	}
}

func TestFetchStopsWhenContextEnds(t *testing.T) {
	f := &fakeAPIs{depsDev: map[string]string{}}
	srv := f.server(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := newTestClient(srv).Fetch(ctx, []string{"acme/a"}, testNow); err == nil {
		t.Error("Fetch with a cancelled context returned no error")
	}
}

func TestNewResultValidation(t *testing.T) {
	cases := []struct {
		name  string
		score float64
		date  string
		ok    bool
	}{
		{"deps.dev timestamp", 5, "2026-08-24T00:00:00Z", true},
		{"plain date", 0, "2026-11-30", true},
		{"top score", 10, "2026-11-30", true},
		{"negative", -1, "2026-11-30", false},
		{"above ten", 10.5, "2026-11-30", false},
		{"no date", 5, "", false},
		{"bad date", 5, "yesterday", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, ok := newResult("a/b", SourceDepsDev, tc.score, tc.date, "", nil, testNow)
			if ok != tc.ok {
				t.Errorf("newResult(%v, %q) ok = %v, want %v", tc.score, tc.date, ok, tc.ok)
			}
		})
	}
}
