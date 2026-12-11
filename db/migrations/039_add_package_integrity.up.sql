-- 039_add_package_integrity.up.sql
-- Component integrity (#516): the checksum an SBOM states for each package
-- and the result of comparing it with the hash its registry publishes.
--
-- Both columns are parallel to package_names (same index = same package).
-- package_hashes holds the strongest stated checksum as 'algo:hex'
-- ('sha512:…'), '' when the SBOM states none.
-- package_integrity holds verified | mismatch | unverifiable | unchecked.
-- Rows ingested before this migration have empty arrays and read as
-- 'unchecked' until re-scanned.
ALTER TABLE sbom_packages ADD COLUMN IF NOT EXISTS package_hashes Array(String) DEFAULT [];
ALTER TABLE sbom_packages ADD COLUMN IF NOT EXISTS package_integrity Array(LowCardinality(String)) DEFAULT [];
