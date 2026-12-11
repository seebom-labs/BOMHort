-- 042_create_kev_catalog.up.sql
-- Known Exploited Vulnerabilities (KEV) catalogue, keyed by (source, cve_id).
--
-- CISA publishes the KEV catalogue as a single JSON file (~1 MB, ~1,300
-- entries) updated daily. The cve-refresher pulls it once per run and inserts
-- a new snapshot when catalogVersion or dateReleased changes.
--
-- Keying by (source, cve_id) with source = 'cisa' leaves room for additional
-- exploited-vulnerability feeds (such as ENISA EUVD) without a second
-- migration. Findings are matched at query time by vuln_id or any entry of
-- aliases, so newly added KEV entries appear on existing findings immediately
-- without rewriting the vulnerabilities table.
--
-- Snapshot semantics match exploit_refs (migration 033): every successful sync
-- of a source writes all of its entries with the same fetched_at, and readers
-- keep only each source's newest fetched_at snapshot. Entries removed upstream
-- disappear on the next sync, and a failed sync leaves the previous snapshot
-- intact.
CREATE TABLE IF NOT EXISTS kev_catalog
(
    source               LowCardinality(String) DEFAULT 'cisa',
    cve_id               String,
    date_added           Date,
    due_date             Date,
    known_ransomware_use Bool                   DEFAULT false,
    required_action      String                 DEFAULT '',
    catalog_version      String                 DEFAULT '',
    date_released        String                 DEFAULT '',
    fetched_at           DateTime               DEFAULT now()
) ENGINE = ReplacingMergeTree(fetched_at)
ORDER BY (source, cve_id);

-- Latest sync status per KEV source (#410). Recorded on every sync attempt
-- (including unchanged checks, failures, and SKIP_KEV=true runs) so
-- monitoring and alert rules can distinguish "no finding is on KEV" from
-- "KEV catalogue is missing, disabled, or failing to refresh".
CREATE TABLE IF NOT EXISTS kev_sync_status
(
    source          LowCardinality(String),
    status          LowCardinality(String),
    catalog_version String   DEFAULT '',
    date_released   String   DEFAULT '',
    entry_count     UInt64   DEFAULT 0,
    last_attempt_at DateTime,
    last_success_at DateTime DEFAULT toDateTime(0),
    last_error      String   DEFAULT ''
) ENGINE = ReplacingMergeTree(last_attempt_at)
ORDER BY source;
