-- 042_create_epss_scores.up.sql
-- EPSS scores per CVE (#64).
--
-- FIRST's Exploit Prediction Scoring System estimates, for every published
-- CVE, the probability that it is exploited in the wild within the next 30
-- days (epss_score) and ranks that score among all CVEs (epss_percentile),
-- both 0-1. The cve-refresher downloads the daily feed (one gzip-compressed
-- CSV, about 3 MB) and stores it as one day.
--
-- A reference table keyed by CVE, not per-SBOM data, so no ownership
-- columns: a finding is matched at query time by its vuln_id or any of its
-- aliases, the way exploit_refs is. Readers use the newest score_date only.
--
-- model_version is kept with every day: scores of different EPSS models
-- are not comparable.
--
-- 30 days are kept. The refresher deletes older days after each new one,
-- counted from the newest stored day rather than by TTL, so a feed that
-- stops updating never empties the table. One partition per day makes
-- that delete drop whole parts.
--
-- ORDER BY starts with the low-cardinality score_date: every read filters
-- on the newest day.
CREATE TABLE IF NOT EXISTS epss_scores
(
    score_date      Date,
    cve_id          String,
    epss_score      Float32,
    epss_percentile Float32,
    model_version   LowCardinality(String)
) ENGINE = ReplacingMergeTree
PARTITION BY score_date
ORDER BY (score_date, cve_id);

-- The outcome of the refresher's EPSS syncs, so a client can tell "EPSS is
-- not loaded" (never synced, disabled, failing) from "this CVE has no
-- score": without it, both leave a finding without the fields.
--
-- One row per (source, status) holds the newest attempt that ended that
-- way, so the newest attempt and the newest success are both kept without
-- reading the previous state first. status is loaded, unchanged (the feed's
-- day was already stored), failed or skipped (the sync is turned off).
-- last_error is the failure, without the feed URL.
CREATE TABLE IF NOT EXISTS epss_sync_status
(
    source          LowCardinality(String),
    status          LowCardinality(String),
    last_attempt_at DateTime,
    last_error      String DEFAULT ''
) ENGINE = ReplacingMergeTree(last_attempt_at)
ORDER BY (source, status);
