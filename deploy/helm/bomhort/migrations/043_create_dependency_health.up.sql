-- 043_create_dependency_health.up.sql
-- Maintainer health per GitHub repository (issue 82, lottery factor).
--
-- The cve-refresher periodically fetches contributor metrics for repos
-- behind packages that appear in at least two SBOMs and stores one row per
-- fetch. lottery_factor is the 1 to 5 score derived from the number of
-- contributors active in the last 6 months (1 single maintainer, 5 healthy
-- team). package_name and package_purl identify one representative package
-- for the repo so the API can show a name and count the projects using it.
--
-- A reference table keyed by repo URL, not per-SBOM data, so no ownership
-- columns: exposure (used-by project counts) is computed at query time from
-- sbom_packages, the way exploit_refs are matched by vuln_id at query time.
--
-- ReplacingMergeTree(fetched_at) collapses re-fetches of the same repo to
-- the newest snapshot.
CREATE TABLE IF NOT EXISTS dependency_health
(
    repo_url                String,
    package_name            String DEFAULT '',
    package_purl            String DEFAULT '',
    total_contributors      UInt32,
    active_contributors_6m  UInt32,
    top_contributor_pct     Float32,
    last_commit_date        DateTime64(3),
    last_release_date       DateTime64(3),
    commits_per_month       Float32,
    is_archived             UInt8,
    lottery_factor          UInt8,
    fetched_at              DateTime64(3)
) ENGINE = ReplacingMergeTree(fetched_at)
ORDER BY (repo_url);
