-- 038_create_cve_records.up.sql
-- Authoritative CVE List (CVEProject/cvelistV5) projection per CVE (#527).
--
-- cve-refresher populates this table via release zip initial load or local
-- mirror and hourly deltaLog.json incremental updates (CVE JSON 5.1 / 5.2).
-- Global reference table (no ownership columns): findings join at query time
-- by cve_id (vuln_id or any alias), mirroring exploit_refs (migration 033).
--
-- ReplacingMergeTree(modified) keeps the latest upstream revision per cve_id
-- on background merges; readers query with FINAL where freshness matters.
CREATE TABLE IF NOT EXISTS cve_records
(
    cve_id                String,
    state                 LowCardinality(String) DEFAULT '',
    cna_cvss_score        Float64                DEFAULT 0,
    cna_cvss_vector       String                 DEFAULT '',
    cna_cvss_version      LowCardinality(String) DEFAULT '',
    adp_cvss_score        Float64                DEFAULT 0,
    adp_cvss_vector       String                 DEFAULT '',
    adp_cvss_version      LowCardinality(String) DEFAULT '',
    ssvc_exploitation     LowCardinality(String) DEFAULT '',
    ssvc_automatable      LowCardinality(String) DEFAULT '',
    ssvc_technical_impact LowCardinality(String) DEFAULT '',
    ssvc_timestamp        DateTime64(3)          DEFAULT toDateTime64(0, 3),
    cwe_ids               Array(String)          DEFAULT [],
    affected_purls        Array(String)          DEFAULT [],
    modified              DateTime64(3)          DEFAULT toDateTime64(0, 3),
    synced_at             DateTime64(3)          DEFAULT now64(3)
) ENGINE = ReplacingMergeTree(modified)
ORDER BY cve_id;
