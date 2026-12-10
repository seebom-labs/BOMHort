package epss

import (
	"context"
	"errors"
	"io"
	"testing"
	"time"

	"github.com/seebom-labs/bomhort/backend/internal/exploit"
)

type fakeStore struct {
	latest    time.Time
	latestErr error
	insertErr error
	inserted  []*Snapshot
	prunedTo  []time.Time
}

func (f *fakeStore) LatestEPSSDate(context.Context) (time.Time, error) {
	return f.latest, f.latestErr
}

func (f *fakeStore) InsertEPSSScores(_ context.Context, s *Snapshot) error {
	if f.insertErr != nil {
		return f.insertErr
	}
	f.inserted = append(f.inserted, s)
	return nil
}

func (f *fakeStore) PruneEPSSScores(_ context.Context, keepFrom time.Time) error {
	f.prunedTo = append(f.prunedTo, keepFrom)
	return nil
}

func feedFetcher(t *testing.T, body string) exploit.Fetcher {
	return func(context.Context, string) (io.ReadCloser, error) {
		return io.NopCloser(gz(t, body)), nil
	}
}

func day(s string) time.Time {
	d, _ := time.Parse(time.DateOnly, s)
	return d
}

func TestSyncStoresANewDayAndPrunesOldOnes(t *testing.T) {
	store := &fakeStore{latest: day("2026-12-08")}
	res, err := Sync(context.Background(), store, feedFetcher(t, header+"CVE-1999-0001,0.1,0.2\n"), "https://x")
	if err != nil {
		t.Fatal(err)
	}
	if res.Skipped || res.Scores != 1 || !res.Date.Equal(day("2026-12-09")) {
		t.Errorf("result = %+v", res)
	}
	if len(store.inserted) != 1 || store.inserted[0].Scores[0].CVEID != "CVE-1999-0001" {
		t.Fatalf("inserted = %+v", store.inserted)
	}
	// 30 days kept: 2026-11-10 .. 2026-12-09.
	if len(store.prunedTo) != 1 || !store.prunedTo[0].Equal(day("2026-11-10")) {
		t.Errorf("pruned before %v, want 2026-11-10", store.prunedTo)
	}
}

func TestSyncFirstRun(t *testing.T) {
	store := &fakeStore{}
	if _, err := Sync(context.Background(), store, feedFetcher(t, header+"CVE-1999-0001,0.1,0.2\n"), "https://x"); err != nil {
		t.Fatal(err)
	}
	if len(store.inserted) != 1 {
		t.Errorf("first day not stored")
	}
}

// A second run on the same day, or a mirror that lags behind, writes
// nothing and prunes nothing.
func TestSyncSkipsADayThatIsNotNewer(t *testing.T) {
	for _, latest := range []string{"2026-12-09", "2026-12-10"} {
		store := &fakeStore{latest: day(latest)}
		res, err := Sync(context.Background(), store, feedFetcher(t, header+"CVE-1999-0001,0.1,0.2\n"), "https://x")
		if err != nil {
			t.Fatal(err)
		}
		if !res.Skipped || len(store.inserted) != 0 || len(store.prunedTo) != 0 {
			t.Errorf("stored %s: result %+v, inserted %d, pruned %d", latest, res, len(store.inserted), len(store.prunedTo))
		}
	}
}

func TestSyncFailuresKeepTheStoredDays(t *testing.T) {
	boom := errors.New("boom")
	cases := map[string]struct {
		store *fakeStore
		fetch exploit.Fetcher
	}{
		"download": {&fakeStore{}, func(context.Context, string) (io.ReadCloser, error) { return nil, boom }},
		"parse":    {&fakeStore{}, feedFetcher(t, header+"CVE-1999-0001,2,0.2\n")},
		"latest":   {&fakeStore{latestErr: boom}, feedFetcher(t, header+"CVE-1999-0001,0.1,0.2\n")},
		"insert":   {&fakeStore{insertErr: boom}, feedFetcher(t, header+"CVE-1999-0001,0.1,0.2\n")},
	}
	for name, c := range cases {
		if _, err := Sync(context.Background(), c.store, c.fetch, "https://x"); err == nil {
			t.Errorf("%s: no error", name)
		}
		if len(c.store.inserted) != 0 || len(c.store.prunedTo) != 0 {
			t.Errorf("%s: store changed (inserted %d, pruned %d)", name, len(c.store.inserted), len(c.store.prunedTo))
		}
	}
}
