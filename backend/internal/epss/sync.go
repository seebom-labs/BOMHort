package epss

import (
	"context"
	"fmt"
	"time"

	"github.com/seebom-labs/bomhort/backend/internal/exploit"
)

// KeepDays is how many score days are kept, counted back from the newest
// stored day. Pruning follows the stored data, not the clock, so a feed
// that stops updating never empties the table.
const KeepDays = 30

// Store persists EPSS snapshots.
type Store interface {
	// LatestEPSSDate returns the newest stored score day, or the zero time
	// when there is none.
	LatestEPSSDate(ctx context.Context) (time.Time, error)
	// InsertEPSSScores writes one day in a single batch.
	InsertEPSSScores(ctx context.Context, snap *Snapshot) error
	// PruneEPSSScores deletes every day before keepFrom.
	PruneEPSSScores(ctx context.Context, keepFrom time.Time) error
}

// Result reports one sync.
type Result struct {
	Date         time.Time
	ModelVersion string
	Scores       int
	// Skipped is true when the feed's day was not newer than the stored one.
	Skipped bool
}

// Sync downloads the feed at url and stores its day unless that day is
// already stored, then drops the days older than KeepDays. A failure leaves
// the stored days as they are.
func Sync(ctx context.Context, store Store, fetch exploit.Fetcher, url string) (Result, error) {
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

	latest, err := store.LatestEPSSDate(ctx)
	if err != nil {
		return res, fmt.Errorf("load latest day: %w", err)
	}
	if !latest.IsZero() && !snap.Date.After(latest) {
		res.Skipped = true
		return res, nil
	}
	if err := store.InsertEPSSScores(ctx, snap); err != nil {
		return res, fmt.Errorf("insert: %w", err)
	}
	if err := store.PruneEPSSScores(ctx, snap.Date.AddDate(0, 0, -(KeepDays-1))); err != nil {
		return res, fmt.Errorf("prune: %w", err)
	}
	return res, nil
}
