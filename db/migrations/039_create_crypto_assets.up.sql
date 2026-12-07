CREATE TABLE IF NOT EXISTS crypto_documents (
    ingested_at DateTime64(3),
    sbom_id UUID,
    generation UUID,
    cluster LowCardinality(String) DEFAULT '',
    namespace LowCardinality(String) DEFAULT '',
    project LowCardinality(String) DEFAULT ''
) ENGINE = MergeTree()
ORDER BY (sbom_id, ingested_at, generation);

CREATE TABLE IF NOT EXISTS crypto_assets (
    ingested_at DateTime64(3),
    sbom_id UUID,
    generation UUID,
    asset_index UInt32,
    cluster LowCardinality(String) DEFAULT '',
    namespace LowCardinality(String) DEFAULT '',
    project LowCardinality(String) DEFAULT '',
    name String,
    asset_type LowCardinality(String),
    bom_ref String,
    asset_json String
) ENGINE = ReplacingMergeTree(ingested_at)
ORDER BY (sbom_id, generation, asset_index);

CREATE TABLE IF NOT EXISTS crypto_repair_payload (
    repair_id UUID,
    sbom_id UUID,
    package_spdx_ids Array(String),
    package_names Array(String),
    package_versions Array(String),
    package_purls Array(String),
    package_licenses Array(String),
    package_license_sources Array(String),
    package_depths Array(UInt16),
    license_discrepancy Array(String),
    rel_source_indices Array(UInt32),
    rel_target_indices Array(UInt32),
    rel_types Array(String),
    license_ids Array(String),
    license_counts Array(UInt32),
    license_non_compliant Array(Array(String)),
    license_exempted Array(Array(String)),
    cluster LowCardinality(String) DEFAULT '',
    namespace LowCardinality(String) DEFAULT '',
    project LowCardinality(String) DEFAULT ''
) ENGINE = MergeTree()
ORDER BY (repair_id);
