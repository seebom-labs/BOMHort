-- 042_create_scorecard_results.up.sql
-- OpenSSF Scorecard per upstream repository (#61).
--
-- The cve-refresher maps the corpus' Go and GitHub packages to their GitHub
-- repository (github.ExtractGitHubRepo, the mapping github_repo_metadata
-- uses) and stores one Scorecard result per repository: deps.dev first, one
-- batch call per 100 repositories, api.scorecard.dev for the ones deps.dev
-- has no Scorecard for. A result is refreshed once it is older than seven
-- days, Scorecard's own cadence.
--
-- status says what is known:
--   ok         a Scorecard was found; score, checks and date are set
--   not-found  neither source has a Scorecard for the repository
-- A failed lookup (network error, 429, 5xx) writes no row, so it is retried
-- on the next run instead of being remembered as not-found.
--
-- A reference table keyed by repository, not per-SBOM data, so no ownership
-- columns: a package is matched to its repository at query time.
--
-- The checks are parallel arrays like sbom_packages' package_* columns;
-- check_scores keeps Scorecard's -1 for an inconclusive check.
CREATE TABLE IF NOT EXISTS scorecard_results
(
    repo              String,
    status            LowCardinality(String),
    source            LowCardinality(String)        DEFAULT '',
    score             Float32                       DEFAULT 0,
    check_names       Array(LowCardinality(String)),
    check_scores      Array(Int8),
    check_reasons     Array(String),
    scorecard_date    Date                          DEFAULT toDate(0),
    scorecard_version String                        DEFAULT '',
    fetched_at        DateTime
) ENGINE = ReplacingMergeTree(fetched_at)
ORDER BY (repo);
