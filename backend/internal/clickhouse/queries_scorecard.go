package clickhouse

import (
	"context"
	"fmt"
	"sort"
	"time"

	gh "github.com/seebom-labs/bomhort/backend/internal/github"
	"github.com/seebom-labs/bomhort/backend/internal/scorecard"
	"github.com/seebom-labs/bomhort/backend/pkg/dto"
)

// OpenSSF Scorecard per upstream repository (#61). The cve-refresher writes
// scorecard_results through the scorecard.Store methods below; the gateway
// reads one package's result with QueryPackageScorecard. Packages are mapped
// to a repository with github.ExtractGitHubRepo, the mapping the
// archived-repo report uses, so both features agree on which repository a
// package comes from.

// ScorecardRepos returns the "owner/repo" key of every GitHub repository a
// golang or github package of the corpus maps to.
func (c *Client) ScorecardRepos(ctx context.Context) ([]string, error) {
	seen := map[string]struct{}{}
	err := c.scanGitHubPurls(ctx, "", func(purl string) {
		if owner, repo, ok := gh.ExtractGitHubRepo(purl); ok {
			seen[gh.RepoKey(owner, repo)] = struct{}{}
		}
	})
	if err != nil {
		return nil, err
	}
	repos := make([]string, 0, len(seen))
	for r := range seen {
		repos = append(repos, r)
	}
	sort.Strings(repos)
	return repos, nil
}

// ScorecardFetchedAt returns when each stored repository was last fetched.
func (c *Client) ScorecardFetchedAt(ctx context.Context) (map[string]time.Time, error) {
	rows, err := c.Conn.Query(ctx, `
		SELECT repo, max(fetched_at)
		FROM scorecard_results
		GROUP BY repo
	`)
	if err != nil {
		return nil, fmt.Errorf("failed to query scorecard fetch times: %w", err)
	}
	defer rows.Close()

	out := map[string]time.Time{}
	for rows.Next() {
		var (
			repo string
			at   time.Time
		)
		if err := rows.Scan(&repo, &at); err != nil {
			return nil, fmt.Errorf("failed to scan scorecard fetch time: %w", err)
		}
		out[repo] = at
	}
	return out, rows.Err()
}

// InsertScorecardResults writes results in one batch.
func (c *Client) InsertScorecardResults(ctx context.Context, results []scorecard.Result) error {
	if len(results) == 0 {
		return nil
	}
	batch, err := c.Conn.PrepareBatch(ctx, `INSERT INTO scorecard_results (repo, status, source, score, check_names, check_scores, check_reasons, scorecard_date, scorecard_version, fetched_at)`)
	if err != nil {
		return fmt.Errorf("failed to prepare scorecard batch: %w", err)
	}
	for _, r := range results {
		names := make([]string, len(r.Checks))
		scores := make([]int8, len(r.Checks))
		reasons := make([]string, len(r.Checks))
		for i, ch := range r.Checks {
			names[i], scores[i], reasons[i] = ch.Name, ch.Score, ch.Reason
		}
		date := r.Date
		if date.IsZero() {
			date = time.Unix(0, 0).UTC()
		}
		if err := batch.Append(r.Repo, r.Status, r.Source, r.Score, names, scores, reasons, date, r.Version, r.FetchedAt); err != nil {
			return fmt.Errorf("failed to append scorecard result %s: %w", r.Repo, err)
		}
	}
	return batch.Send()
}

// maxPackageRepos bounds the purls looked at for one package name. A name
// almost always maps to one repository; the limit only guards against a
// name shared by unrelated modules.
const maxPackageRepos = 100

// QueryPackageScorecard returns the Scorecard of the repository a package
// (by name, as on the package detail page) comes from.
func (c *Client) QueryPackageScorecard(ctx context.Context, packageName string) (*dto.PackageScorecardResponse, error) {
	rows, err := c.Conn.Query(ctx, `
		SELECT DISTINCT `+archivedPurlCleanExpr+` AS purl_clean
		FROM (
			SELECT lower(pkg_purl) AS purl_lower
			FROM sbom_packages
			ARRAY JOIN package_names AS dep_name, package_purls AS pkg_purl
			WHERE dep_name = ? AND `+archivedPurlFilter+`
		)
		LIMIT ?
	`, packageName, maxPackageRepos)
	if err != nil {
		return nil, fmt.Errorf("failed to query package purls: %w", err)
	}
	seen := map[string]struct{}{}
	for rows.Next() {
		var purl string
		if err := rows.Scan(&purl); err != nil {
			rows.Close()
			return nil, fmt.Errorf("failed to scan package purl: %w", err)
		}
		if owner, repo, ok := gh.ExtractGitHubRepo(purl); ok {
			seen[gh.RepoKey(owner, repo)] = struct{}{}
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("failed to read package purls: %w", err)
	}
	repos := make([]string, 0, len(seen))
	for r := range seen {
		repos = append(repos, r)
	}
	sort.Strings(repos)

	var stored []scorecard.Result
	if len(repos) > 0 {
		if stored, err = c.queryScorecardResults(ctx, repos); err != nil {
			return nil, err
		}
	}
	return packageScorecard(packageName, repos, stored), nil
}

// queryScorecardResults loads the newest stored result of each repo.
func (c *Client) queryScorecardResults(ctx context.Context, repos []string) ([]scorecard.Result, error) {
	rows, err := c.Conn.Query(ctx, `
		SELECT repo, status, source, score, check_names, check_scores, check_reasons,
		       scorecard_date, scorecard_version, fetched_at
		FROM scorecard_results FINAL
		WHERE repo IN (?)
	`, repos)
	if err != nil {
		return nil, fmt.Errorf("failed to query scorecard results: %w", err)
	}
	defer rows.Close()

	var out []scorecard.Result
	for rows.Next() {
		var (
			r       scorecard.Result
			names   []string
			scores  []int8
			reasons []string
		)
		if err := rows.Scan(&r.Repo, &r.Status, &r.Source, &r.Score, &names, &scores, &reasons,
			&r.Date, &r.Version, &r.FetchedAt); err != nil {
			return nil, fmt.Errorf("failed to scan scorecard result: %w", err)
		}
		for i := range names {
			ch := scorecard.Check{Name: names[i]}
			if i < len(scores) {
				ch.Score = scores[i]
			}
			if i < len(reasons) {
				ch.Reason = reasons[i]
			}
			r.Checks = append(r.Checks, ch)
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// packageScorecard builds the response for a package that maps to repos
// (sorted) and has the stored results. A repository with a Scorecard wins
// over one without; among equals the first repository in order does.
func packageScorecard(packageName string, repos []string, stored []scorecard.Result) *dto.PackageScorecardResponse {
	resp := &dto.PackageScorecardResponse{PackageName: packageName, Checks: []dto.ScorecardCheck{}}
	if len(repos) == 0 {
		resp.Status = dto.ScorecardNotApplicable
		return resp
	}
	byRepo := make(map[string]scorecard.Result, len(stored))
	for _, r := range stored {
		byRepo[r.Repo] = r
	}
	var pick *scorecard.Result
	for _, repo := range repos {
		r, ok := byRepo[repo]
		if !ok {
			continue
		}
		if pick == nil || (pick.Status != scorecard.StatusOK && r.Status == scorecard.StatusOK) {
			pick = &r
		}
	}
	if pick == nil {
		resp.Status = dto.ScorecardNotFetched
		resp.Repo = repos[0]
		return resp
	}

	resp.Repo = pick.Repo
	resp.Status = pick.Status
	resp.Source = pick.Source
	resp.FetchedAt = pick.FetchedAt.UTC().Format(time.RFC3339)
	if pick.Status != scorecard.StatusOK {
		return resp
	}
	resp.Score = pick.Score
	resp.Date = pick.Date.Format(time.DateOnly)
	resp.Version = pick.Version
	for _, ch := range pick.Checks {
		resp.Checks = append(resp.Checks, dto.ScorecardCheck{Name: ch.Name, Score: ch.Score, Reason: ch.Reason})
	}
	return resp
}
