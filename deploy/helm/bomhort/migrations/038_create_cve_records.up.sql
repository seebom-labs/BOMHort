-- 038_create_cve_records.up.sql
-- Rich CVE records projected from CVEProject/cvelistV5 (#527).
--
-- Reference table keyed by CVE id, refreshed by cve-refresher from a local
-- cvelistV5 mirror (git clone + deltaLog.json or release zip). Findings join at
-- query time by vuln_id or aliases, without rewriting vulnerabilities rows.
CREATE TABLE IF NOT EXISTS cve_records
(
    cve_id                  String,
    cna_cvss                Float32                 DEFAULT 0,
    cna_cvss_vector         String                  DEFAULT '',
    cna_cvss_version        LowCardinality(String)  DEFAULT '',
    adp_cvss                Float32                 DEFAULT 0,
    adp_cvss_vector         String                  DEFAULT '',
    adp_cvss_version        LowCardinality(String)  DEFAULT '',
    ssvc_exploitation       LowCardinality(String)  DEFAULT '',
    ssvc_automatable        LowCardinality(String)  DEFAULT '',
    ssvc_technical_impact   LowCardinality(String)  DEFAULT '',
    ssvc_timestamp          DateTime                DEFAULT toDateTime(0),
    cwe_ids                 Array(String)           DEFAULT [],
    affected_purls          Array(String)           DEFAULT [],
    modified                DateTime
) ENGINE = ReplacingMergeTree(modified)
ORDER BY cve_id;
