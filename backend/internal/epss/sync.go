package epss

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/seebom-labs/bomhort/backend/internal/exploit"
)

// KeepDays is how many score days are kept, counted back from the newest
// stored day. Pruning follows the stored data, not the clock, so a feed
// that stops updating never empties the table.
const KeepDays = 30

// MinShareOfStoredDay is the smallest share of the stored day's scores a
// newer day must have to replace it. The newest day replaces the whole
// day on every finding, so a feed cut short would hide most scores.
const MinShareOfStoredDay = 0.5

// Source names the feed in epss_sync_status.
const Source = "first"

// Sync outcomes, as stored in epss_sync_status.status.
const (
	StatusLoaded    = "loaded"    // a new day was stored
	StatusUnchanged = "unchanged" // the feed's day is the stored day
	StatusFailed    = "failed"    // nothing stored; the stored days stay current
	StatusSkipped   = "skipped"   // SKIP_EPSS=true
)

// Attempt is the outcome of one sync, recorded so a client can tell "EPSS
// is not loaded" from "this CVE has no score".
type Attempt struct {
	Status string
	At     time.Time
	// Error is the failure of a failed attempt, without the feed URL.
	Error string
}

// Store persists EPSS snapshots and sync outcomes.
type Store interface {
	// LatestEPSSDay returns the newest stored score day and its number of
	// scores, or the zero time when there is none.
	LatestEPSSDay(ctx context.Context) (time.Time, int, error)
	// InsertEPSSScores writes one day in a single batch.
	InsertEPSSScores(ctx context.Context, snap *Snapshot) error
	// PruneEPSSScores deletes every day before keepFrom.
	PruneEPSSScores(ctx context.Context, keepFrom time.Time) error
	// RecordEPSSSync stores the outcome of one sync.
	RecordEPSSSync(ctx context.Context, a Attempt) error
}

// Result reports one sync.
type Result struct {
	Date         time.Time
	ModelVersion string
	Scores       int
	// Skipped is true when the feed's day is the stored day.
	Skipped bool
}

// Sync downloads the feed at url and stores its day unless that day is
// already stored, then drops the days older than KeepDays. A feed that
// cannot be trusted fails instead: a day more than one day ahead of now, a
// day older than the stored one, or a newer day with fewer than
// MinShareOfStoredDay of the stored day's scores. A failure leaves the
// stored days as they are. Every outcome is recorded with the time now.
func Sync(ctx context.Context, store Store, fetch exploit.Fetcher, url string, now time.Time) (Result, error) {
	res, err := sync(ctx, store, fetch, url, now)
	a := Attempt{Status: StatusLoaded, At: now}
	switch {
	case err != nil:
		a.Status, a.Error = StatusFailed, SafeError(err)
	case res.Skipped:
		a.Status = StatusUnchanged
	}
	if rerr := store.RecordEPSSSync(ctx, a); rerr != nil {
		return res, errors.Join(err, fmt.Errorf("record sync: %w", rerr))
	}
	return res, err
}

// RecordSkipped records that the sync is turned off (SKIP_EPSS=true).
func RecordSkipped(ctx context.Context, store Store, now time.Time) error {
	return store.RecordEPSSSync(ctx, Attempt{Status: StatusSkipped, At: now})
}

func sync(ctx context.Context, store Store, fetch exploit.Fetcher, url string, now time.Time) (Result, error) {
	body, err := fetch(ctx, url)
	if err != nil {
		return Result{}, fmt.Errorf("fetch: %w", err)
	}
	snap, err := Parse(body)
	body.Close()
	if err != nil {
		return Result{}, fmt.Errorf("parse: %w", err)
	}
	res := Result{Date: snap.Date, ModelVersion: snap.ModelVersion, Scores: len(snap.Scores)}

	// A future day would become the current one and prune every real day,
	// and the real feed would then look already stored.
	if tomorrow := now.UTC().Truncate(24*time.Hour).AddDate(0, 0, 1); snap.Date.After(tomorrow) {
		return res, fmt.Errorf("feed day %s is ahead of the clock (%s)",
			snap.Date.Format(time.DateOnly), now.UTC().Format(time.DateOnly))
	}
	latest, stored, err := store.LatestEPSSDay(ctx)
	if err != nil {
		return res, fmt.Errorf("load latest day: %w", err)
	}
	if !latest.IsZero() {
		switch {
		case snap.Date.Equal(latest):
			res.Skipped = true
			return res, nil
		case snap.Date.Before(latest):
			// A mirror serving an old file is a failure, not a success.
			return res, fmt.Errorf("feed day %s is older than the stored day %s",
				snap.Date.Format(time.DateOnly), latest.Format(time.DateOnly))
		case float64(len(snap.Scores)) < MinShareOfStoredDay*float64(stored):
			return res, fmt.Errorf("feed day %s has %d scores, fewer than half of the %d stored for %s",
				snap.Date.Format(time.DateOnly), len(snap.Scores), stored, latest.Format(time.DateOnly))
		}
	}
	if err := store.InsertEPSSScores(ctx, snap); err != nil {
		return res, fmt.Errorf("insert: %w", err)
	}
	if err := store.PruneEPSSScores(ctx, snap.Date.AddDate(0, 0, -(KeepDays-1))); err != nil {
		return res, fmt.Errorf("prune: %w", err)
	}
	return res, nil
}

// maxErrorRunes caps a stored error.
const maxErrorRunes = 500

// SafeError is err's message without the request URL, which may carry a
// mirror's credentials, capped at maxErrorRunes. Use it wherever a sync
// error is shown or stored.
func SafeError(err error) string {
	msg := err.Error()
	var ue *url.Error
	if errors.As(err, &ue) {
		msg = strings.ReplaceAll(msg, ue.Error(), ue.Op+": "+ue.Err.Error())
	}
	if r := []rune(msg); len(r) > maxErrorRunes {
		msg = string(r[:maxErrorRunes])
	}
	return msg
}
