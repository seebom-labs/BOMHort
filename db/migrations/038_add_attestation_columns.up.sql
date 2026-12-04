-- 038_add_attestation_columns.up.sql
-- Attestation metadata for OCI registry and in-toto SBOM ingestion (#525).
ALTER TABLE sboms
    ADD COLUMN IF NOT EXISTS attestation_predicate LowCardinality(String) DEFAULT '',
    ADD COLUMN IF NOT EXISTS builder_id LowCardinality(String) DEFAULT '',
    ADD COLUMN IF NOT EXISTS attestation_verified UInt8 DEFAULT 0;
