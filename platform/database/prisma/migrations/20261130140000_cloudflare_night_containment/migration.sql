BEGIN;

CREATE TABLE "cloudflare_night_dispatches" (
    "tenant_id" TEXT NOT NULL,
    "execution_key" TEXT NOT NULL,
    "alert_ref" TEXT NOT NULL,
    "ip" INET NOT NULL,
    "status" TEXT NOT NULL,
    "received_at" TIMESTAMPTZ(3) NOT NULL,
    "updated_at" TIMESTAMPTZ(3) NOT NULL,
    CONSTRAINT "cloudflare_night_dispatches_pkey" PRIMARY KEY ("tenant_id", "execution_key"),
    CONSTRAINT "cloudflare_night_dispatches_fields_bounded" CHECK (
      char_length("tenant_id") BETWEEN 1 AND 128 AND char_length("execution_key") BETWEEN 1 AND 128
      AND char_length("alert_ref") BETWEEN 1 AND 128 AND char_length("status") BETWEEN 1 AND 64
    )
);

CREATE INDEX "cloudflare_night_dispatches_tenant_received_idx"
  ON "cloudflare_night_dispatches" ("tenant_id", "received_at" DESC);

CREATE TABLE "cloudflare_night_leases" (
    "tenant_id" TEXT NOT NULL,
    "ip" INET NOT NULL,
    "execution_key" TEXT NOT NULL,
    "item_comment" TEXT NOT NULL,
    "item_id" TEXT,
    "add_operation_id" TEXT,
    "remove_operation_id" TEXT,
    "status" TEXT NOT NULL,
    "revision" INTEGER NOT NULL DEFAULT 1,
    "started_at" TIMESTAMPTZ(3) NOT NULL,
    "expires_at" TIMESTAMPTZ(3) NOT NULL,
    "hard_expires_at" TIMESTAMPTZ(3) NOT NULL,
    "updated_at" TIMESTAMPTZ(3) NOT NULL,
    CONSTRAINT "cloudflare_night_leases_pkey" PRIMARY KEY ("tenant_id", "ip"),
    CONSTRAINT "cloudflare_night_leases_revision_positive" CHECK ("revision" >= 1),
    CONSTRAINT "cloudflare_night_leases_status_valid" CHECK (
      "status" IN ('claiming', 'adding', 'active', 'unknown', 'cleanup_pending', 'removing', 'removed', 'failed')
    ),
    CONSTRAINT "cloudflare_night_leases_time_bounds" CHECK (
      "expires_at" >= "started_at" AND "hard_expires_at" >= "expires_at"
      AND "hard_expires_at" <= "started_at" + INTERVAL '4 hours'
    ),
    CONSTRAINT "cloudflare_night_leases_fields_bounded" CHECK (
      char_length("tenant_id") BETWEEN 1 AND 128 AND char_length("execution_key") BETWEEN 1 AND 128
      AND char_length("item_comment") BETWEEN 1 AND 500
      AND ("item_id" IS NULL OR char_length("item_id") <= 128)
      AND ("add_operation_id" IS NULL OR char_length("add_operation_id") <= 128)
      AND ("remove_operation_id" IS NULL OR char_length("remove_operation_id") <= 128)
    )
);

CREATE INDEX "cloudflare_night_leases_reconcile_idx"
  ON "cloudflare_night_leases" ("tenant_id", "status", "expires_at", "updated_at");

-- Cloudflare permits only one pending list bulk operation per account. Unknown state is
-- intentionally sticky and requires reconciliation/administrative review before any mutation.
CREATE TABLE "cloudflare_night_provider_mutations" (
    "tenant_id" TEXT PRIMARY KEY,
    "state" TEXT NOT NULL,
    "operation_id" TEXT,
    "claimed_at" TIMESTAMPTZ(3) NOT NULL,
    "updated_at" TIMESTAMPTZ(3) NOT NULL,
    CONSTRAINT "cloudflare_night_provider_mutations_state_valid"
      CHECK ("state" IN ('idle', 'claimed', 'pending', 'unknown')),
    CONSTRAINT "cloudflare_night_provider_mutations_operation_valid"
      CHECK (("state" = 'pending' AND "operation_id" IS NOT NULL) OR ("state" <> 'pending'))
);

COMMIT;
