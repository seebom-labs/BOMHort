package clickhouse

import (
	"context"
	"fmt"
	"time"

	"github.com/seebom-labs/bomhort/backend/internal/github"
	"github.com/seebom-labs/bomhort/backend/pkg/dto"
)

// Dependency health snapshots (dependency_health, migration 043, issue 82).
// One row per GitHub repo and fetch; ReplacingMergeTree(fetched_at)
// collapses re-fetches to the newest snapshot.

// DependencyHealthRow is one snapshot plus the representative package the
// API attributes the repo to.
type DependencyHealthRow struct {
	Metrics     github.MaintainerMetrics
	PackageName string
	PackagePURL string
}

// InsertDependencyHealth writes snapshots in one batch.
func (c *Client) InsertDependencyHealth(ctx context.Context, rows []DependencyHealthRow) error {
	if len(rows) == 0 {
		return nil
	}
	batch, err := c.Conn.PrepareBatch(ctx, `INSERT INTO dependency_health (
		repo_url, package_name, package_purl, total_contributors,
		active_contributors_6m, top_contributor_pct, last_commit_date,
		last_release_date, commits_per_month, is_archived, lottery_factor,
		fetched_at)`)
	if err != nil {
		return fmt.Errorf("failed to prepare dependency_health batch: %w", err)
	}
	for _, r := range rows {
		m := r.Metrics
		if err := batch.Append(
			m.RepoURL, r.PackageName, r.PackagePURL,
			uint32(maxInt(m.TotalContributors, 0)), uint32(maxInt(m.ActiveContributors, 0)),
			float32(m.TopContributorPct), zeroTime64(m.LastCommitDate), zeroTime64(m.LastReleaseDate),
			float32(m.CommitFrequency), boolToUInt8(m.IsArchived), uint8(clampLotteryFactor(m.LotteryFactor)),
			zeroTime64(m.FetchedAt),
		); err != nil {
			return fmt.Errorf("failed to append dependency health for %s: %w", m.RepoURL, err)
		}
	}
	return batch.Send()
}

// QueryLatestHealthFetchedAt returns the newest fetched_at per repo_url
// for the given repos, so the refresher can enforce the 7 day cache from
// issue 82 without refetching fresh snapshots.
func (c *Client) QueryLatestHealthFetchedAt(ctx context.Context, repoURLs []string) (map[string]time.Time, error) {
	out := make(map[string]time.Time)
	if len(repoURLs) == 0 {
		return out, nil
	}
	rows, err := c.Conn.Query(ctx, `
		SELECT repo_url, max(fetched_at)
		FROM dependency_health FINAL
		WHERE repo_url IN (?)
		GROUP BY repo_url
	`, repoURLs)
	if err != nil {
		return nil, fmt.Errorf("failed to query dependency health fetched_at: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var repoURL string
		var fetchedAt time.Time
		if err := rows.Scan(&repoURL, &fetchedAt); err != nil {
			return nil, fmt.Errorf("failed to scan dependency health fetched_at: %w", err)
		}
		out[repoURL] = fetchedAt
	}
	return out, rows.Err()
}

// QueryLotteryFactor returns packages at or below the lottery factor
// threshold with summary counts over the whole snapshot table. sortBy is
// a whitelist value normalized by the handler ("lottery_factor",
// "used_by_projects", or "last_commit"); anything else falls back to the
// lottery factor order. Used-by counts follow the pattern in
// QueryDependencyStats: sbom_packages alone, project keyed by the stored
// project with a source_file fallback, so no join over sboms is needed.
func (c *Client) QueryLotteryFactor(ctx context.Context, threshold uint8, sortBy string) (*dto.LotteryFactorResponse, error) {
	orderBy := lotteryOrderBy(sortBy)
	rows, err := c.Conn.Query(ctx, `
		SELECT h.package_name, h.repo_url, h.lottery_factor,
			h.active_contributors_6m,
			h.top_contributor_pct,
			toString(toDate(h.last_commit_date)),
			coalesce(u.used_by, 0),
			h.last_commit_date, h.is_archived, h.last_release_date
		FROM (SELECT * FROM dependency_health FINAL) AS h
		LEFT JOIN (
			SELECT dep_purl,
				uniqExact(if(project != '', project, source_file)) AS used_by
			FROM sbom_packages
			ARRAY JOIN package_purls AS dep_purl
			WHERE dep_purl != ''
			GROUP BY dep_purl
		) AS u ON u.dep_purl = h.package_purl
		WHERE h.lottery_factor <= ?
		ORDER BY `+orderBy+`
		LIMIT ?
	`, threshold, uint64(500))
	if err != nil {
		return nil, fmt.Errorf("failed to query lottery factor: %w", err)
	}
	defer rows.Close()

	items := []dto.LotteryFactorItem{}
	now := time.Now().UTC()
	for rows.Next() {
		var item dto.LotteryFactorItem
		var factor uint8
		var active uint32
		var topPct float32
		var lastCommit time.Time
		var isArchived uint8
		var lastRelease time.Time
		if err := rows.Scan(&item.PackageName, &item.RepoURL, &factor,
			&active, &topPct, &item.LastCommit, &item.UsedByProjects,
			&lastCommit, &isArchived, &lastRelease); err != nil {
			return nil, fmt.Errorf("failed to scan lottery factor row: %w", err)
		}
		item.LotteryFactor = int(factor)
		item.ActiveMaintainers = int(active)
		item.TopContributorPct = float64(topPct)
		m := github.MaintainerMetrics{
			TopContributorPct: item.TopContributorPct,
			LastCommitDate:    lastCommit,
			LastReleaseDate:   lastRelease,
			IsArchived:        isArchived != 0,
		}
		item.RiskFlags = m.RiskFlags(now)
		if item.RiskFlags == nil {
			item.RiskFlags = []string{}
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("rows error: %w", err)
	}

	summary, err := c.queryLotterySummary(ctx, now)
	if err != nil {
		return nil, err
	}
	return &dto.LotteryFactorResponse{AtRiskPackages: items, Summary: summary}, nil
}

func (c *Client) queryLotterySummary(ctx context.Context, now time.Time) (dto.LotteryFactorSummary, error) {
	var s dto.LotteryFactorSummary
	staleBefore := now.AddDate(-1, 0, 0)
	err := c.Conn.QueryRow(ctx, `
		SELECT count(),
			countIf(lottery_factor = 1),
			countIf(lottery_factor = 2),
			countIf(is_archived = 1),
			countIf(last_commit_date < ?)
		FROM dependency_health FINAL
	`, staleBefore).Scan(
		&s.TotalPackagesAnalyzed, &s.LotteryFactor1, &s.LotteryFactor2,
		&s.ArchivedDependencies, &s.StaleDependencies)
	if err != nil {
		return s, fmt.Errorf("failed to query lottery factor summary: %w", err)
	}
	return s, nil
}

// lotteryOrderBy maps a normalized sort key to a fixed ORDER BY clause.
// The raw parameter never reaches SQL.
func lotteryOrderBy(sortBy string) string {
	switch sortBy {
	case "used_by_projects":
		return "used_by DESC, h.lottery_factor ASC, h.repo_url ASC"
	case "last_commit":
		return "h.last_commit_date ASC, h.lottery_factor ASC, h.repo_url ASC"
	default:
		return "h.lottery_factor ASC, used_by DESC, h.repo_url ASC"
	}
}

func clampLotteryFactor(f int) int {
	if f < 1 {
		return 1
	}
	if f > 5 {
		return 5
	}
	return f
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func boolToUInt8(b bool) uint8 {
	if b {
		return 1
	}
	return 0
}

// zeroTime64 maps the Go zero time to the Unix epoch, which DateTime64
// columns accept; a literal zero time can fall outside the column range.
func zeroTime64(t time.Time) time.Time {
	if t.IsZero() {
		return time.Unix(0, 0).UTC()
	}
	return t
}
