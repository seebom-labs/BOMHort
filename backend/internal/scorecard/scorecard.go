// Package scorecard fetches the OpenSSF Scorecard of upstream GitHub
// repositories (#61).
//
// deps.dev embeds the Scorecard in its project records and has a batch
// endpoint, so it is asked first, 100 repositories per call.
// api.scorecard.dev, one call per repository, is asked only for the
// repositories deps.dev has no Scorecard for. Share-alike sources such as
// ecosyste.ms are not used: their licence would reach the stored data (#61).
//
// A lookup that fails (network error, 429, 5xx, an undecodable body) is left
// out of the result. The caller stores only what it got, so a failure is
// retried on the next run instead of being remembered as "no Scorecard".
package scorecard

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"net/http"
	"net/url"
	"strings"
	"time"

	json "github.com/goccy/go-json"

	"github.com/seebom-labs/bomhort/backend/internal/ratelimit"
)

const (
	// DefaultDepsDevURL is the public deps.dev API root.
	DefaultDepsDevURL = "https://api.deps.dev"
	// DefaultScorecardURL is the public OpenSSF Scorecard API root.
	DefaultScorecardURL = "https://api.scorecard.dev"

	// StatusOK marks a repository with a Scorecard.
	StatusOK = "ok"
	// StatusNotFound marks a repository neither source has a Scorecard for.
	StatusNotFound = "not-found"

	// SourceDepsDev and SourceScorecardAPI say where a result came from.
	SourceDepsDev      = "depsdev"
	SourceScorecardAPI = "scorecard-api"

	// batchSize is the number of repositories per deps.dev batch call.
	batchSize = 100

	defaultRate  = 2.0
	defaultBurst = 4

	// maxResponseSize bounds one response body, the same cap the deps.dev
	// license resolver uses. A larger body is cut off and fails to decode.
	maxResponseSize = 10 << 20

	userAgent = "bomhort-cve-refresher"
)

// Check is one Scorecard check. Score is 0-10, or -1 when Scorecard could
// not decide (the check does not apply, or the data was not there).
type Check struct {
	Name   string `json:"name"`
	Score  int8   `json:"score"`
	Reason string `json:"reason"`
}

// Result is what is known about one repository's Scorecard.
type Result struct {
	// Repo is the lowercase "owner/repo" key of github.RepoKey.
	Repo   string
	Status string
	Source string
	// Score is the aggregate score, 0-10. Zero unless Status is StatusOK.
	Score   float32
	Checks  []Check
	Date    time.Time
	Version string
	// FetchedAt is when BOMHort asked, not when Scorecard ran (Date).
	FetchedAt time.Time
}

// Client fetches Scorecards from deps.dev with api.scorecard.dev as fallback.
type Client struct {
	depsDevURL   string
	scorecardURL string
	httpClient   *http.Client
	limiter      *ratelimit.TokenBucket
}

// NewClient creates a client against the public APIs.
func NewClient() *Client {
	return NewClientWithURLs(DefaultDepsDevURL, DefaultScorecardURL)
}

// NewClientWithURLs creates a client against the given API roots (tests,
// mirrors).
func NewClientWithURLs(depsDevURL, scorecardURL string) *Client {
	return &Client{
		depsDevURL:   strings.TrimRight(depsDevURL, "/"),
		scorecardURL: strings.TrimRight(scorecardURL, "/"),
		httpClient:   &http.Client{Timeout: 30 * time.Second},
		limiter:      ratelimit.NewTokenBucket(defaultRate, defaultBurst),
	}
}

// Fetch looks up repos ("owner/repo" keys) and returns a result for every
// repository a source gave a definite answer for. Repositories missing from
// the map could not be looked up and should be retried later. The error is
// non-nil only when ctx ends.
func (c *Client) Fetch(ctx context.Context, repos []string, now time.Time) (map[string]Result, error) {
	results := make(map[string]Result, len(repos))
	var fallback []string
	for start := 0; start < len(repos); start += batchSize {
		batch := repos[start:min(start+batchSize, len(repos))]
		answered, err := c.fetchDepsDevBatch(ctx, batch, now)
		if err != nil {
			if ctx.Err() != nil {
				return results, ctx.Err()
			}
			// deps.dev is unavailable for this batch. Asking
			// api.scorecard.dev one call per repository instead would turn
			// an outage into thousands of calls; the next run retries.
			log.Printf("  WARNING: deps.dev Scorecard batch failed, %d repositories retried on the next run: %v", len(batch), err)
			continue
		}
		for _, repo := range batch {
			if r, ok := answered[repo]; ok {
				results[repo] = r
				continue
			}
			fallback = append(fallback, repo)
		}
	}

	for _, repo := range fallback {
		r, ok, err := c.fetchScorecardAPI(ctx, repo, now)
		if err != nil {
			if ctx.Err() != nil {
				return results, ctx.Err()
			}
			log.Printf("  WARNING: Scorecard for %s not fetched, retried on the next run: %v", repo, err)
			continue
		}
		if ok {
			results[repo] = r
			continue
		}
		results[repo] = Result{Repo: repo, Status: StatusNotFound, FetchedAt: now}
	}
	return results, nil
}

// projectID is the deps.dev project key of a GitHub repository.
func projectID(repo string) string { return "github.com/" + repo }

type projectBatchRequest struct {
	Requests  []projectRequest `json:"requests"`
	PageToken string           `json:"pageToken,omitempty"`
}

type projectRequest struct {
	ProjectKey projectKey `json:"projectKey"`
}

type projectKey struct {
	ID string `json:"id"`
}

type projectBatchResponse struct {
	Responses []struct {
		Request projectRequest `json:"request"`
		Project *struct {
			Scorecard *depsDevScorecard `json:"scorecard"`
		} `json:"project"`
	} `json:"responses"`
	NextPageToken string `json:"nextPageToken"`
}

type depsDevScorecard struct {
	Date         string         `json:"date"`
	OverallScore float64        `json:"overallScore"`
	Scorecard    scorecardBuild `json:"scorecard"`
	Checks       []rawCheck     `json:"checks"`
}

type scorecardBuild struct {
	Version string `json:"version"`
}

type rawCheck struct {
	Name   string  `json:"name"`
	Score  float64 `json:"score"`
	Reason string  `json:"reason"`
}

// fetchDepsDevBatch returns the repositories of batch that deps.dev has a
// valid Scorecard for. A repository it does not know, or knows without a
// Scorecard, is left out for the fallback.
func (c *Client) fetchDepsDevBatch(ctx context.Context, batch []string, now time.Time) (map[string]Result, error) {
	reqs := make([]projectRequest, len(batch))
	wanted := make(map[string]string, len(batch))
	for i, repo := range batch {
		reqs[i] = projectRequest{ProjectKey: projectKey{ID: projectID(repo)}}
		wanted[strings.ToLower(projectID(repo))] = repo
	}

	answered := map[string]Result{}
	// Every page answers at least one request, so the batch needs at most
	// len(batch) pages. The cap and the repeated-token check keep a broken
	// server from paging forever.
	pageToken := ""
	for page := 1; page <= len(batch); page++ {
		body, err := json.Marshal(projectBatchRequest{Requests: reqs, PageToken: pageToken})
		if err != nil {
			return nil, err
		}
		var br projectBatchResponse
		if err := c.do(ctx, http.MethodPost, c.depsDevURL+"/v3alpha/projectbatch", body, &br); err != nil {
			return nil, err
		}
		for _, item := range br.Responses {
			repo, ok := wanted[strings.ToLower(item.Request.ProjectKey.ID)]
			if !ok || item.Project == nil || item.Project.Scorecard == nil {
				continue
			}
			sc := item.Project.Scorecard
			r, ok := newResult(repo, SourceDepsDev, sc.OverallScore, sc.Date, sc.Scorecard.Version, sc.Checks, now)
			if ok {
				answered[repo] = r
			}
		}
		if br.NextPageToken == "" || br.NextPageToken == pageToken {
			return answered, nil
		}
		pageToken = br.NextPageToken
	}
	return answered, nil
}

type scorecardAPIResponse struct {
	Date      string         `json:"date"`
	Score     float64        `json:"score"`
	Scorecard scorecardBuild `json:"scorecard"`
	Checks    []rawCheck     `json:"checks"`
}

// fetchScorecardAPI asks api.scorecard.dev for one repository. ok is false
// when the API has no Scorecard for it (404).
func (c *Client) fetchScorecardAPI(ctx context.Context, repo string, now time.Time) (Result, bool, error) {
	owner, name, found := strings.Cut(repo, "/")
	if !found {
		return Result{}, false, fmt.Errorf("invalid repository key %q", repo)
	}
	endpoint := c.scorecardURL + "/projects/github.com/" + url.PathEscape(owner) + "/" + url.PathEscape(name)
	var sr scorecardAPIResponse
	if err := c.do(ctx, http.MethodGet, endpoint, nil, &sr); err != nil {
		if errors.Is(err, errNotFound) {
			return Result{}, false, nil
		}
		return Result{}, false, err
	}
	r, ok := newResult(repo, SourceScorecardAPI, sr.Score, sr.Date, sr.Scorecard.Version, sr.Checks, now)
	if !ok {
		return Result{}, false, fmt.Errorf("invalid Scorecard (score %v, date %q)", sr.Score, sr.Date)
	}
	return r, true, nil
}

// newResult validates a Scorecard. A score outside 0-10 or a missing date is
// not a Scorecard BOMHort should show; a check with a score outside -1..10
// is dropped on its own.
func newResult(repo, source string, score float64, date, version string, raw []rawCheck, now time.Time) (Result, bool) {
	if math.IsNaN(score) || score < 0 || score > 10 {
		return Result{}, false
	}
	d, err := parseDate(date)
	if err != nil {
		return Result{}, false
	}
	checks := make([]Check, 0, len(raw))
	for _, ch := range raw {
		if ch.Name == "" || math.IsNaN(ch.Score) || ch.Score < -1 || ch.Score > 10 {
			continue
		}
		checks = append(checks, Check{Name: ch.Name, Score: int8(math.Round(ch.Score)), Reason: ch.Reason})
	}
	return Result{
		Repo:      repo,
		Status:    StatusOK,
		Source:    source,
		Score:     float32(score),
		Checks:    checks,
		Date:      d,
		Version:   version,
		FetchedAt: now,
	}, true
}

// parseDate accepts the RFC 3339 timestamp of deps.dev and the plain date of
// api.scorecard.dev.
func parseDate(s string) (time.Time, error) {
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t.UTC().Truncate(24 * time.Hour), nil
	}
	return time.Parse(time.DateOnly, s)
}

// errNotFound is a 404 from either API.
var errNotFound = errors.New("not found")

// do sends one rate-limited request and decodes a 200 response into out.
func (c *Client) do(ctx context.Context, method, endpoint string, body []byte, out any) error {
	if err := c.limiter.Wait(ctx); err != nil {
		return err
	}
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint, reader)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", userAgent)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusNotFound:
		return errNotFound
	case resp.StatusCode != http.StatusOK:
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxResponseSize)).Decode(out); err != nil {
		return fmt.Errorf("decoding response: %w", err)
	}
	return nil
}
