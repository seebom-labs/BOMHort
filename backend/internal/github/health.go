package github

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	json "github.com/goccy/go-json"
)

// MaintainerMetrics describes the single-maintainer ("lottery factor" or
// "bus factor") risk posture of one GitHub repository. It is computed from
// the contributors list, the weekly contributor statistics, the latest
// release, and the repo metadata endpoint, and is persisted in the
// dependency_health table (migration 043).
type MaintainerMetrics struct {
	RepoURL            string
	TotalContributors  int
	ActiveContributors int     // committed in the last 6 months
	TopContributorPct  float64 // share of commits by the top contributor, last 12 months
	LastCommitDate     time.Time
	LastReleaseDate    time.Time
	CommitFrequency    float64 // commits per month, last 12 months
	IsArchived         bool
	LotteryFactor      int // 1 (critical) to 5 (healthy), see LotteryFactorFor
	FetchedAt          time.Time
}

// Risk flag names surfaced by the API and the UI.
const (
	RiskFlagStale      = "stale"
	RiskFlagArchived   = "archived"
	RiskFlagBusFactor1 = "bus_factor_1"
	RiskFlagNoReleases = "no_releases"
)

// ErrStatsUnavailable means GitHub has not computed the contributor
// statistics yet (it answers 202 while computing). Callers should skip this
// repo for this refresh round instead of storing partial metrics.
var ErrStatsUnavailable = errors.New("github: contributor stats unavailable")

// statsRetryAttempts bounds the 202 retry loop for /stats/contributors.
// GitHub computes statistics asynchronously; a short bounded retry covers
// the common case without pinning a worker slot.
const statsRetryAttempts = 3

// maxContributorPages bounds contributors pagination per repo fetch. At
// 100 per page this still counts up to 500 contributors, which is far above
// the range where the exact count changes the lottery factor.
const maxContributorPages = 5

// LotteryFactorFor maps the number of contributors active in the last
// 6 months to the 1 to 5 scale from issue 82: 1 critical (0 to 1 active),
// 2 high (2 active), 3 medium (3 to 4 active), 4 low (5 to 9 active),
// 5 healthy (10 or more active).
func LotteryFactorFor(activeContributors6m int) int {
	switch {
	case activeContributors6m <= 1:
		return 1
	case activeContributors6m == 2:
		return 2
	case activeContributors6m <= 4:
		return 3
	case activeContributors6m <= 9:
		return 4
	default:
		return 5
	}
}

// RiskFlags derives the display flags for one metrics snapshot as of now.
// Order is deterministic: bus_factor_1, stale, archived, no_releases.
func (m MaintainerMetrics) RiskFlags(now time.Time) []string {
	var flags []string
	if m.TopContributorPct > 80 {
		flags = append(flags, RiskFlagBusFactor1)
	}
	if m.LastCommitDate.IsZero() || now.Sub(m.LastCommitDate) > 365*24*time.Hour {
		flags = append(flags, RiskFlagStale)
	}
	if m.IsArchived {
		flags = append(flags, RiskFlagArchived)
	}
	if m.LastReleaseDate.IsZero() {
		flags = append(flags, RiskFlagNoReleases)
	}
	return flags
}

type contributorEntry struct {
	Login         string `json:"login"`
	Contributions int    `json:"contributions"`
}

type contributorWeek struct {
	Week    int64 `json:"w"`
	Adds    int   `json:"a"`
	Deletes int   `json:"d"`
	Commits int   `json:"c"`
}

type contributorStats struct {
	Author struct {
		Login string `json:"login"`
	} `json:"author"`
	Total int               `json:"total"`
	Weeks []contributorWeek `json:"weeks"`
}

type latestReleaseResponse struct {
	PublishedAt string `json:"published_at"`
}

// FetchMaintainerMetrics fetches and scores the maintainer health of one
// repository. Rate limiting returns ErrRateLimited. A definite 404 on the
// repo endpoint returns (nil, nil) so callers can skip the repo without
// treating it as a failure. Contributor statistics that GitHub has not
// computed yet return ErrStatsUnavailable after a bounded retry.
func (r *Resolver) FetchMaintainerMetrics(ctx context.Context, owner, repo string) (*MaintainerMetrics, error) {
	if !ValidOwner(owner) || !ValidRepo(repo) {
		return nil, nil
	}
	m := &MaintainerMetrics{
		RepoURL:   "https://github.com/" + owner + "/" + repo,
		FetchedAt: time.Now().UTC(),
	}

	archived, pushedAt, definite404, err := r.fetchRepoArchived(ctx, owner, repo)
	if err != nil {
		return nil, err
	}
	if definite404 {
		return nil, nil
	}
	m.IsArchived = archived
	m.LastCommitDate = pushedAt

	total, err := r.fetchContributorCount(ctx, owner, repo)
	if err != nil {
		return nil, err
	}
	m.TotalContributors = total

	active6m, topPct, commitsPerMonth, lastWeekCommit, err := r.fetchContributorActivity(ctx, owner, repo, m.FetchedAt)
	if err != nil {
		return nil, err
	}
	m.ActiveContributors = active6m
	m.TopContributorPct = topPct
	m.CommitFrequency = commitsPerMonth
	if lastWeekCommit.After(m.LastCommitDate) {
		m.LastCommitDate = lastWeekCommit
	}

	// Latest release is best-effort: a repo without releases is a valid
	// result (zero date, no_releases flag), not an error.
	if releasedAt, err := r.fetchLatestRelease(ctx, owner, repo); err == nil {
		m.LastReleaseDate = releasedAt
	} else if errors.Is(err, ErrRateLimited) {
		return nil, err
	}

	m.LotteryFactor = LotteryFactorFor(m.ActiveContributors)
	return m, nil
}

// fetchRepoArchived reads archived status and pushed_at from the repo
// endpoint. pushed_at is the fallback last-commit signal when the weekly
// statistics carry no recent week.
func (r *Resolver) fetchRepoArchived(ctx context.Context, owner, repo string) (archived bool, pushedAt time.Time, definite404 bool, err error) {
	if err := r.limiter.Wait(ctx); err != nil {
		return false, time.Time{}, false, err
	}
	url := fmt.Sprintf("%s/repos/%s/%s", r.apiBase, owner, repo)
	resp, err := r.doGitHubGet(ctx, url)
	if err != nil {
		if errors.Is(err, ErrRateLimited) {
			return false, time.Time{}, false, ErrRateLimited
		}
		return false, time.Time{}, false, fmt.Errorf("fetch repo %s/%s: %w", owner, repo, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		_, _ = io.Copy(io.Discard, resp.Body)
		return false, time.Time{}, true, nil
	}
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, resp.Body)
		return false, time.Time{}, false, fmt.Errorf("fetch repo %s/%s: unexpected status %d", owner, repo, resp.StatusCode)
	}
	var rr repoResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxResponseSize)).Decode(&rr); err != nil {
		return false, time.Time{}, false, fmt.Errorf("decode repo %s/%s: %w", owner, repo, err)
	}
	if rr.PushedAt != "" {
		if t, err := time.Parse(time.RFC3339, rr.PushedAt); err == nil {
			pushedAt = t
		}
	}
	return rr.Archived, pushedAt, false, nil
}

// fetchContributorCount counts contributors across the paginated
// contributors endpoint, capped at maxContributorPages pages.
func (r *Resolver) fetchContributorCount(ctx context.Context, owner, repo string) (int, error) {
	total := 0
	url := fmt.Sprintf("%s/repos/%s/%s/contributors?per_page=100&anon=true", r.apiBase, owner, repo)
	for page := 0; page < maxContributorPages && url != ""; page++ {
		if err := r.limiter.Wait(ctx); err != nil {
			return 0, err
		}
		resp, err := r.doGitHubGet(ctx, url)
		if err != nil {
			if errors.Is(err, ErrRateLimited) {
				return 0, ErrRateLimited
			}
			return 0, fmt.Errorf("fetch contributors %s/%s: %w", owner, repo, err)
		}
		if resp.StatusCode == http.StatusNotFound {
			_ = resp.Body.Close()
			return 0, nil
		}
		if resp.StatusCode != http.StatusOK {
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			return 0, fmt.Errorf("fetch contributors %s/%s: unexpected status %d", owner, repo, resp.StatusCode)
		}
		var entries []contributorEntry
		decodeErr := json.NewDecoder(io.LimitReader(resp.Body, maxResponseSize)).Decode(&entries)
		next := parseGitHubNextLink(resp.Header.Get("Link"))
		_ = resp.Body.Close()
		if decodeErr != nil {
			return 0, fmt.Errorf("decode contributors %s/%s: %w", owner, repo, decodeErr)
		}
		total += len(entries)
		url = next
	}
	return total, nil
}

// fetchContributorActivity computes active-in-6-months count, top
// contributor share and commits per month from the weekly statistics.
// GitHub answers 202 while statistics are being computed; retry a bounded
// number of times, then report ErrStatsUnavailable.
func (r *Resolver) fetchContributorActivity(ctx context.Context, owner, repo string, now time.Time) (active6m int, topPct float64, commitsPerMonth float64, lastCommit time.Time, err error) {
	url := fmt.Sprintf("%s/repos/%s/%s/stats/contributors", r.apiBase, owner, repo)
	var stats []contributorStats
	for attempt := 0; attempt < statsRetryAttempts; attempt++ {
		if err := r.limiter.Wait(ctx); err != nil {
			return 0, 0, 0, time.Time{}, err
		}
		resp, err := r.doGitHubGet(ctx, url)
		if err != nil {
			if errors.Is(err, ErrRateLimited) {
				return 0, 0, 0, time.Time{}, ErrRateLimited
			}
			return 0, 0, 0, time.Time{}, fmt.Errorf("fetch contributor stats %s/%s: %w", owner, repo, err)
		}
		if resp.StatusCode == http.StatusAccepted {
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			continue
		}
		if resp.StatusCode == http.StatusNotFound {
			_ = resp.Body.Close()
			return 0, 0, 0, time.Time{}, nil
		}
		if resp.StatusCode != http.StatusOK {
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			return 0, 0, 0, time.Time{}, fmt.Errorf("fetch contributor stats %s/%s: unexpected status %d", owner, repo, resp.StatusCode)
		}
		decodeErr := json.NewDecoder(io.LimitReader(resp.Body, maxResponseSize)).Decode(&stats)
		_ = resp.Body.Close()
		if decodeErr != nil {
			return 0, 0, 0, time.Time{}, fmt.Errorf("decode contributor stats %s/%s: %w", owner, repo, decodeErr)
		}
		break
	}
	if len(stats) == 0 {
		return 0, 0, 0, time.Time{}, ErrStatsUnavailable
	}

	cutoff6m := now.AddDate(0, -6, 0)
	cutoff12m := now.AddDate(-1, 0, 0)
	var total12m int
	top12m := 0
	for _, s := range stats {
		authorCommits12m := 0
		active := false
		for _, w := range s.Weeks {
			weekStart := time.Unix(w.Week, 0).UTC()
			if w.Commits > 0 {
				if weekStart.After(lastCommit) {
					lastCommit = weekStart
				}
				if !weekStart.Before(cutoff6m) {
					active = true
				}
			}
			if !weekStart.Before(cutoff12m) {
				authorCommits12m += w.Commits
			}
		}
		if active {
			active6m++
		}
		total12m += authorCommits12m
		if authorCommits12m > top12m {
			top12m = authorCommits12m
		}
	}
	if total12m > 0 {
		topPct = float64(top12m) * 100 / float64(total12m)
		commitsPerMonth = float64(total12m) / 12
	}
	return active6m, topPct, commitsPerMonth, lastCommit, nil
}

// fetchLatestRelease returns the publish date of the latest release. A
// repo without releases (404) returns the zero time and no error.
func (r *Resolver) fetchLatestRelease(ctx context.Context, owner, repo string) (time.Time, error) {
	if err := r.limiter.Wait(ctx); err != nil {
		return time.Time{}, err
	}
	url := fmt.Sprintf("%s/repos/%s/%s/releases/latest", r.apiBase, owner, repo)
	resp, err := r.doGitHubGet(ctx, url)
	if err != nil {
		if errors.Is(err, ErrRateLimited) {
			return time.Time{}, ErrRateLimited
		}
		return time.Time{}, fmt.Errorf("fetch latest release %s/%s: %w", owner, repo, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		_, _ = io.Copy(io.Discard, resp.Body)
		return time.Time{}, nil
	}
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, resp.Body)
		return time.Time{}, fmt.Errorf("fetch latest release %s/%s: unexpected status %d", owner, repo, resp.StatusCode)
	}
	var lr latestReleaseResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxResponseSize)).Decode(&lr); err != nil {
		return time.Time{}, fmt.Errorf("decode latest release %s/%s: %w", owner, repo, err)
	}
	if lr.PublishedAt == "" {
		return time.Time{}, nil
	}
	t, err := time.Parse(time.RFC3339, lr.PublishedAt)
	if err != nil {
		return time.Time{}, fmt.Errorf("parse latest release date %s/%s: %w", owner, repo, err)
	}
	return t, nil
}

// parseGitHubNextLink extracts the rel="next" URL from an RFC 5988 Link
// header, or "" when there is no next page.
func parseGitHubNextLink(linkHeader string) string {
	for _, part := range strings.Split(linkHeader, ",") {
		part = strings.TrimSpace(part)
		if !strings.HasSuffix(part, `rel="next"`) {
			continue
		}
		start := strings.Index(part, "<")
		end := strings.Index(part, ">")
		if start >= 0 && end > start {
			return part[start+1 : end]
		}
	}
	return ""
}
