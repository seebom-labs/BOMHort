package scorecard

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"
)

type fakeStore struct {
	repos     []string
	fetchedAt map[string]time.Time
	inserted  [][]Result
	insertErr error
	// insertCtxErrs records ctx.Err() of every insert call.
	insertCtxErrs []error
}

func (s *fakeStore) ScorecardRepos(context.Context) ([]string, error) { return s.repos, nil }

func (s *fakeStore) ScorecardFetchedAt(context.Context) (map[string]time.Time, error) {
	return s.fetchedAt, nil
}

func (s *fakeStore) InsertScorecardResults(ctx context.Context, rows []Result) error {
	s.insertCtxErrs = append(s.insertCtxErrs, ctx.Err())
	if s.insertErr != nil {
		return s.insertErr
	}
	s.inserted = append(s.inserted, slices.Clone(rows))
	return nil
}

func (s *fakeStore) stored() []Result {
	var all []Result
	for _, b := range s.inserted {
		all = append(all, b...)
	}
	return all
}

// fakeFetcher answers from a fixed map and records what it was asked.
type fakeFetcher struct {
	answers map[string]Result
	asked   []string
	err     error
}

func (f *fakeFetcher) Fetch(_ context.Context, repos []string, _ time.Time) (map[string]Result, error) {
	f.asked = append(f.asked, repos...)
	out := map[string]Result{}
	for _, r := range repos {
		if a, ok := f.answers[r]; ok {
			out[r] = a
		}
	}
	return out, f.err
}

func TestSyncFetchesOnlyDueRepos(t *testing.T) {
	store := &fakeStore{
		repos: []string{"a/fresh", "a/stale", "a/new", "a/new", "a/failing", "a/gone"},
		fetchedAt: map[string]time.Time{
			"a/fresh": testNow.Add(-24 * time.Hour),
			"a/stale": testNow.Add(-RefreshAfter - time.Hour),
		},
	}
	fetch := &fakeFetcher{answers: map[string]Result{
		"a/stale": {Repo: "a/stale", Status: StatusOK, Score: 6},
		"a/new":   {Repo: "a/new", Status: StatusOK, Score: 8},
		"a/gone":  {Repo: "a/gone", Status: StatusNotFound},
	}}

	rep, err := Sync(context.Background(), store, fetch, testNow)
	if err != nil {
		t.Fatalf("Sync: %v", err)
	}
	// Never fetched first (alphabetical), then the stalest; the fresh
	// result is not asked for again, the duplicate only once.
	wantAsked := []string{"a/failing", "a/gone", "a/new", "a/stale"}
	if !slices.Equal(fetch.asked, wantAsked) {
		t.Errorf("asked = %v, want %v", fetch.asked, wantAsked)
	}
	want := Report{Repos: 6, Due: 4, Found: 2, NotFound: 1, Failed: 1}
	if rep != want {
		t.Errorf("report = %+v, want %+v", rep, want)
	}
	var stored []string
	for _, r := range store.stored() {
		stored = append(stored, r.Repo)
	}
	// The failed lookup is not stored, so the next run asks again.
	if !slices.Equal(stored, []string{"a/gone", "a/new", "a/stale"}) {
		t.Errorf("stored = %v", stored)
	}
}

func TestSyncNothingDue(t *testing.T) {
	store := &fakeStore{
		repos:     []string{"a/fresh"},
		fetchedAt: map[string]time.Time{"a/fresh": testNow.Add(-time.Hour)},
	}
	fetch := &fakeFetcher{}
	rep, err := Sync(context.Background(), store, fetch, testNow)
	if err != nil {
		t.Fatalf("Sync: %v", err)
	}
	if rep.Due != 0 || len(fetch.asked) != 0 || len(store.inserted) != 0 {
		t.Errorf("report %+v, asked %v, inserted %d batches; want nothing", rep, fetch.asked, len(store.inserted))
	}
}

func TestSyncCapsAndBatches(t *testing.T) {
	repos := make([]string, MaxReposPerRun+10)
	answers := map[string]Result{}
	for i := range repos {
		repos[i] = fmt.Sprintf("o/r%05d", i)
		answers[repos[i]] = Result{Repo: repos[i], Status: StatusNotFound}
	}
	store := &fakeStore{repos: repos, fetchedAt: map[string]time.Time{}}
	fetch := &fakeFetcher{answers: answers}

	rep, err := Sync(context.Background(), store, fetch, testNow)
	if err != nil {
		t.Fatalf("Sync: %v", err)
	}
	if rep.Due != MaxReposPerRun || len(fetch.asked) != MaxReposPerRun {
		t.Errorf("due %d, asked %d, want %d", rep.Due, len(fetch.asked), MaxReposPerRun)
	}
	if want := (MaxReposPerRun + insertBatchSize - 1) / insertBatchSize; len(store.inserted) != want {
		t.Errorf("insert batches = %d, want %d", len(store.inserted), want)
	}
}

func TestSyncErrors(t *testing.T) {
	boom := errors.New("boom")

	store := &fakeStore{repos: []string{"a/b"}, fetchedAt: map[string]time.Time{}, insertErr: boom}
	fetch := &fakeFetcher{answers: map[string]Result{"a/b": {Repo: "a/b", Status: StatusOK}}}
	if _, err := Sync(context.Background(), store, fetch, testNow); !errors.Is(err, boom) {
		t.Errorf("insert error = %v, want %v", err, boom)
	}

	store = &fakeStore{repos: []string{"a/b"}, fetchedAt: map[string]time.Time{}}
	fetch = &fakeFetcher{err: context.Canceled}
	if _, err := Sync(context.Background(), store, fetch, testNow); !errors.Is(err, context.Canceled) {
		t.Errorf("fetch error = %v, want %v", err, context.Canceled)
	}
	if len(store.inserted) != 0 {
		t.Errorf("stored %d batches after a failed fetch", len(store.inserted))
	}
}

// timeUpFetcher answers some repositories, then ends the run's context, as
// the refresher's time limit does mid-fetch, and returns the context's error
// with the answers so far (as Client.Fetch does).
type timeUpFetcher struct {
	answers map[string]Result
	cancel  context.CancelFunc
}

func (f *timeUpFetcher) Fetch(ctx context.Context, _ []string, _ time.Time) (map[string]Result, error) {
	f.cancel()
	return f.answers, ctx.Err()
}

func TestSyncStoresWhatWasFetchedWhenTimeIsUp(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	store := &fakeStore{repos: []string{"a/one", "a/three", "a/two"}, fetchedAt: map[string]time.Time{}}
	fetch := &timeUpFetcher{cancel: cancel, answers: map[string]Result{
		"a/one": {Repo: "a/one", Status: StatusOK, Score: 7, FetchedAt: testNow},
		"a/two": {Repo: "a/two", Status: StatusNotFound, FetchedAt: testNow},
	}}

	rep, err := Sync(ctx, store, fetch, testNow)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want the run's context error", err)
	}
	if rep.Due != 3 || rep.Found != 1 || rep.NotFound != 1 || rep.Failed != 1 {
		t.Errorf("report = %+v, want 3 due, 1 found, 1 not found, 1 failed", rep)
	}
	var repos []string
	for _, r := range store.stored() {
		repos = append(repos, r.Repo)
	}
	if !slices.Equal(repos, []string{"a/one", "a/two"}) {
		t.Errorf("stored %v, want the two answers fetched before the time was up", repos)
	}
	for i, ctxErr := range store.insertCtxErrs {
		if ctxErr != nil {
			t.Errorf("insert %d ran on an ended context: %v", i, ctxErr)
		}
	}
}
