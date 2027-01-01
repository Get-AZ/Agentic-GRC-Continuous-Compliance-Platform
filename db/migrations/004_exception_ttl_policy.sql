ALTER TABLE finding_exceptions
    ADD COLUMN IF NOT EXISTS max_ttl_days integer NOT NULL DEFAULT 90;

ALTER TABLE finding_exceptions
    DROP CONSTRAINT IF EXISTS chk_finding_exceptions_positive_ttl;

ALTER TABLE finding_exceptions
    ADD CONSTRAINT chk_finding_exceptions_positive_ttl
    CHECK (max_ttl_days > 0 AND max_ttl_days <= 365);
