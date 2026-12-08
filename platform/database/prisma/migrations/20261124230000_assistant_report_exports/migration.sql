BEGIN;
ALTER TABLE "assistant_artifacts"
    ADD COLUMN "report_id" UUID,
    DROP CONSTRAINT "assistant_artifacts_format",
    ADD CONSTRAINT "assistant_artifacts_format" CHECK ("format" IN ('pdf', 'xlsx', 'csv', 'html'));
COMMIT;
