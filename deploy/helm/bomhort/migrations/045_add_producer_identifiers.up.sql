-- Preserve document-extracted producer identifiers for audit, including
-- values that conflict with and lose to explicit ownership configuration (#461).
ALTER TABLE sboms
    ADD COLUMN IF NOT EXISTS producer_identifiers Map(String, String) DEFAULT map()
    AFTER uploaded_by;
