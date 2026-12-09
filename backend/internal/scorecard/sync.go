package scorecard

import (
	"context"
	"fmt"
	"sort"
	"time"
)

// RefreshAfter is how old a stored result may get before it is fetched
// again. Scorecard itself re-scores repositories about weekly.
const RefreshAfter = 7 * 24 * time.Hour

// MaxReposPerRun bounds one run's lookups, so a first run on a large corpus
// does not keep the refresher busy for hours. The repositories fetched
// longest ago go first; the rest follow on the next runs.
const MaxReposPerRun = 5000

// insertBatchSize is the number of results per ClickHouse insert.
const insertBatchSize = 1000

// partialInsertTimeout bounds storing the results of a run whose context
// ended mid-fetch. The insert runs on a context of its own, since the run's
// is already done.
const partialInsertTimeout = time.Minute

// Store persists Scorecard results.
type Store interface {
	// ScorecardRepos returns the "owner/repo" keys the corpus depends on.
	ScorecardRepos(ctx context.Context) ([]string, error)
	// ScorecardFetchedAt returns when each stored repository was last
	// fetched.
	ScorecardFetchedAt(ctx context.Context) (map[string]time.Time, error)
	// InsertScorecardResults writes results in one batch.
	InsertScorecardResults(ctx context.Context, results []Result) error
}

// Fetcher looks up Scorecards; *Client is the production one.
type Fetcher interface {
	Fetch(ctx context.Context, repos []string, now time.Time) (map[string]Result, error)
}

// Report summarises one Sync run.
type Report struct {
	// Repos is the number of repositories the corpus depends on.
	Repos int
	// Due is the number of repositories looked up this run.
	Due int
	// Found and NotFound are the definite answers that were stored.
	Found    int
	NotFound int
	// Failed lookups were not stored and are retried on the next run.
	Failed int
}

// Sync fetches the Scorecard of every repository the corpus depends on that
// has no result yet or one older than RefreshAfter, and stores the answers.
//
// When ctx ends mid-fetch (the refresher's time limit), the answers fetched so
// far are still stored and ctx's error is returned. Without that, a first run
// that cannot finish in time would start over with the same repositories on
// every run.
func Sync(ctx context.Context, store Store, fetcher Fetcher, now time.Time) (Report, error) {
	var rep Report
	repos, err := store.ScorecardRepos(ctx)
	if err != nil {
		return rep, fmt.Errorf("listing repositories: %w", err)
	}
	rep.Repos = len(repos)
	fetchedAt, err := store.ScorecardFetchedAt(ctx)
	if err != nil {
		return rep, fmt.Errorf("loading stored results: %w", err)
	}

	due := dueRepos(repos, fetchedAt, now)
	rep.Due = len(due)
	if len(due) == 0 {
		return rep, nil
	}

	results, fetchErr := fetcher.Fetch(ctx, due, now)
	insertCtx := ctx
	if fetchErr != nil {
		if ctx.Err() == nil {
			return rep, fetchErr
		}
		var cancel context.CancelFunc
		insertCtx, cancel = context.WithTimeout(context.WithoutCancel(ctx), partialInsertTimeout)
		defer cancel()
	}
	rows := make([]Result, 0, len(results))
	for _, repo := range due {
		r, ok := results[repo]
		if !ok {
			rep.Failed++
			continue
		}
		if r.Status == StatusOK {
			rep.Found++
		} else {
			rep.NotFound++
		}
		rows = append(rows, r)
	}
	for start := 0; start < len(rows); start += insertBatchSize {
		if err := store.InsertScorecardResults(insertCtx, rows[start:min(start+insertBatchSize, len(rows))]); err != nil {
			return rep, fmt.Errorf("storing results: %w", err)
		}
	}
	return rep, fetchErr
}

// dueRepos returns the repositories without a result or with one older than
// RefreshAfter, never-fetched and longest-ago first, at most MaxReposPerRun.
func dueRepos(repos []string, fetchedAt map[string]time.Time, now time.Time) []string {
	due := make([]string, 0, len(repos))
	seen := make(map[string]bool, len(repos))
	for _, repo := range repos {
		if seen[repo] {
			continue
		}
		seen[repo] = true
		if at, ok := fetchedAt[repo]; ok && now.Sub(at) < RefreshAfter {
			continue
		}
		due = append(due, repo)
	}
	sort.Slice(due, func(i, j int) bool {
		a, b := fetchedAt[due[i]], fetchedAt[due[j]]
		if !a.Equal(b) {
			return a.Before(b)
		}
		return due[i] < due[j]
	})
	if len(due) > MaxReposPerRun {
		due = due[:MaxReposPerRun]
	}
	return due
}
