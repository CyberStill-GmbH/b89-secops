BEGIN;

ALTER TABLE "access_sessions"
  ADD COLUMN "authentication_method" TEXT,
  ADD CONSTRAINT "access_sessions_authentication_method_known" CHECK (
    "authentication_method" IS NULL OR "authentication_method" IN ('entra', 'password', 'local')
  );

-- Demo/password sessions have an exclusive subject prefix. Preserve useful provenance for
-- existing sessions while leaving prior Entra sessions without enough evidence as NULL.
UPDATE "access_sessions"
SET "authentication_method" = 'password'
WHERE "subject_id" LIKE 'demo-admin:%';

COMMIT;
