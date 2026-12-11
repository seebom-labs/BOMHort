package epss

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/seebom-labs/bomhort/backend/internal/exploit"
)

type fakeStore struct {
	latest       time.Time
	latestScores int
	latestErr    error
	insertErr    error
	inserted     []*Snapshot
	prunedTo     []time.Time
	recordErr    error
	attempts     []Attempt
}

var now = time.Date(2026, 12, 10, 6, 0, 0, 0, time.UTC)

func (f *fakeStore) RecordEPSSSync(_ context.Context, a Attempt) error {
	f.attempts = append(f.attempts, a)
	return f.recordErr
}

// lastAttempt is the single recorded outcome of a sync.
func (f *fakeStore) lastAttempt(t *testing.T) Attempt {
	t.Helper()
	if len(f.attempts) != 1 {
		t.Fatalf("recorded %d attempts, want 1: %+v", len(f.attempts), f.attempts)
	}
	if !f.attempts[0].At.Equal(now) {
		t.Errorf("attempt at %v, want %v", f.attempts[0].At, now)
	}
	return f.attempts[0]
}

func (f *fakeStore) LatestEPSSDay(context.Context) (time.Time, int, error) {
	return f.latest, f.latestScores, f.latestErr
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
	res, err := Sync(context.Background(), store, feedFetcher(t, header+"CVE-1999-0001,0.1,0.2\n"), "https://x", now)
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
	if a := store.lastAttempt(t); a.Status != StatusLoaded || a.Error != "" {
		t.Errorf("attempt = %+v, want loaded", a)
	}
}

func TestSyncFirstRun(t *testing.T) {
	store := &fakeStore{}
	if _, err := Sync(context.Background(), store, feedFetcher(t, header+"CVE-1999-0001,0.1,0.2\n"), "https://x", now); err != nil {
		t.Fatal(err)
	}
	if len(store.inserted) != 1 {
		t.Errorf("first day not stored")
	}
}

// A second run on the same day writes nothing and prunes nothing.
func TestSyncSkipsTheStoredDay(t *testing.T) {
	store := &fakeStore{latest: day("2026-12-09"), latestScores: 1}
	res, err := Sync(context.Background(), store, feedFetcher(t, header+"CVE-1999-0001,0.1,0.2\n"), "https://x", now)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Skipped || len(store.inserted) != 0 || len(store.prunedTo) != 0 {
		t.Errorf("result %+v, inserted %d, pruned %d", res, len(store.inserted), len(store.prunedTo))
	}
	if a := store.lastAttempt(t); a.Status != StatusUnchanged {
		t.Errorf("attempt = %+v, want unchanged", a)
	}
}

// feedOn is a feed for date with n scores.
func feedOn(date string, n int) string {
	var b strings.Builder
	b.WriteString("#model_version:v2026.06.15,score_date:" + date + "T12:00:20Z\ncve,epss,percentile\n")
	for i := range n {
		fmt.Fprintf(&b, "CVE-2024-%05d,0.1,0.2\n", i+1)
	}
	return b.String()
}

// Feeds that cannot be trusted fail, so the stored days stay current and
// the status shows the problem: a day ahead of the clock would become the
// current day and prune every real one; a day older than the stored one is a
// stale mirror; a newer day with less than half the stored scores is a
// truncated feed.
func TestSyncRejectsUntrustedDays(t *testing.T) {
	// now is 2026-12-10 06:00 UTC.
	for name, c := range map[string]struct {
		store *fakeStore
		feed  string
		want  string
	}{
		"future day":     {&fakeStore{latest: day("2026-12-09"), latestScores: 4}, feedOn("2027-06-01", 4), "feed day 2027-06-01 is ahead of the clock (2026-12-10)"},
		"two days ahead": {&fakeStore{}, feedOn("2026-12-12", 4), "feed day 2026-12-12 is ahead of the clock (2026-12-10)"},
		"older day":      {&fakeStore{latest: day("2026-12-09"), latestScores: 4}, feedOn("2026-12-08", 4), "feed day 2026-12-08 is older than the stored day 2026-12-09"},
		"thin day":       {&fakeStore{latest: day("2026-12-08"), latestScores: 9}, feedOn("2026-12-09", 4), "feed day 2026-12-09 has 4 scores, fewer than half of the 9 stored for 2026-12-08"},
	} {
		res, err := Sync(context.Background(), c.store, feedFetcher(t, c.feed), "https://x", now)
		if err == nil || err.Error() != c.want {
			t.Errorf("%s: err = %v, want %q", name, err, c.want)
		}
		if res.Skipped || len(c.store.inserted) != 0 || len(c.store.prunedTo) != 0 {
			t.Errorf("%s: result %+v, inserted %d, pruned %d", name, res, len(c.store.inserted), len(c.store.prunedTo))
		}
		if a := c.store.lastAttempt(t); a.Status != StatusFailed || a.Error != c.want {
			t.Errorf("%s: attempt = %+v, want failed with %q", name, a, c.want)
		}
	}
}

// The limits of TestSyncRejectsUntrustedDays are inclusive: tomorrow's day,
// for a clock behind the publisher's, and a newer day with exactly half the
// stored scores are stored.
func TestSyncAcceptsDaysAtTheLimits(t *testing.T) {
	for name, c := range map[string]struct {
		store *fakeStore
		feed  string
	}{
		"tomorrow":     {&fakeStore{latest: day("2026-12-09"), latestScores: 4}, feedOn("2026-12-11", 4)},
		"half as many": {&fakeStore{latest: day("2026-12-08"), latestScores: 8}, feedOn("2026-12-09", 4)},
	} {
		if _, err := Sync(context.Background(), c.store, feedFetcher(t, c.feed), "https://x", now); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if len(c.store.inserted) != 1 {
			t.Errorf("%s: day not stored", name)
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
		if _, err := Sync(context.Background(), c.store, c.fetch, "https://x", now); err == nil {
			t.Errorf("%s: no error", name)
		}
		if len(c.store.inserted) != 0 || len(c.store.prunedTo) != 0 {
			t.Errorf("%s: store changed (inserted %d, pruned %d)", name, len(c.store.inserted), len(c.store.prunedTo))
		}
		if a := c.store.lastAttempt(t); a.Status != StatusFailed || a.Error == "" {
			t.Errorf("%s: attempt = %+v, want failed with an error", name, a)
		}
	}
}

// A failed download is recorded without the feed URL, which may carry a
// mirror's credentials.
func TestSyncRecordsAFailureWithoutTheURL(t *testing.T) {
	const feed = "https://user:secret@mirror.example/epss.csv.gz?token=secret"
	store := &fakeStore{}
	fetch := func(context.Context, string) (io.ReadCloser, error) {
		return nil, &url.Error{Op: "Get", URL: feed, Err: errors.New("dial tcp: connection refused")}
	}
	if _, err := Sync(context.Background(), store, fetch, feed, now); err == nil {
		t.Fatal("no error")
	}
	a := store.lastAttempt(t)
	if strings.Contains(a.Error, "secret") || a.Error != "fetch: Get: dial tcp: connection refused" {
		t.Errorf("error = %q", a.Error)
	}
	if long := SafeError(errors.New(strings.Repeat("x", 2*maxErrorRunes))); len([]rune(long)) != maxErrorRunes {
		t.Errorf("error of %d runes not capped", len([]rune(long)))
	}
}

// A sync whose outcome cannot be recorded reports that, along with its own
// error.
func TestSyncReportsARecordFailure(t *testing.T) {
	store := &fakeStore{recordErr: errors.New("clickhouse down")}
	_, err := Sync(context.Background(), store, feedFetcher(t, header+"CVE-1999-0001,0.1,0.2\n"), "https://x", now)
	if err == nil || !strings.Contains(err.Error(), "record sync: clickhouse down") {
		t.Errorf("err = %v", err)
	}
	if len(store.inserted) != 1 {
		t.Errorf("day not stored")
	}
}

func TestRecordSkipped(t *testing.T) {
	store := &fakeStore{}
	if err := RecordSkipped(context.Background(), store, now); err != nil {
		t.Fatal(err)
	}
	if a := store.lastAttempt(t); a.Status != StatusSkipped {
		t.Errorf("attempt = %+v, want skipped", a)
	}
}
