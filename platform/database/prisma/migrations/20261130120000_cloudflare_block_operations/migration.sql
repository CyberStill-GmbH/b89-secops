BEGIN;

CREATE TABLE "cloudflare_block_operations" (
    "tenant_id" TEXT NOT NULL,
    "item_id" TEXT NOT NULL,
    "revision" INTEGER NOT NULL DEFAULT 1,
    "status" TEXT NOT NULL,
    "operation_id" TEXT,
    "item_document" JSONB NOT NULL,
    "actor_id" TEXT NOT NULL,
    "justification" TEXT NOT NULL,
    "mode" TEXT NOT NULL,
    "exclusion_hours" INTEGER,
    "exclusion_status" TEXT NOT NULL,
    "requested_at" TIMESTAMPTZ(3) NOT NULL,
    "updated_at" TIMESTAMPTZ(3) NOT NULL,
    CONSTRAINT "cloudflare_block_operations_pkey" PRIMARY KEY ("tenant_id", "item_id"),
    CONSTRAINT "cloudflare_block_operations_revision_positive" CHECK ("revision" >= 1),
    CONSTRAINT "cloudflare_block_operations_status_valid" CHECK ("status" IN ('unblocking', 'unblocked', 'failed')),
    CONSTRAINT "cloudflare_block_operations_mode_valid" CHECK ("mode" IN ('once', 'false_positive')),
    CONSTRAINT "cloudflare_block_operations_exclusion_valid" CHECK (
      ("mode" = 'once' AND "exclusion_hours" IS NULL AND "exclusion_status" = 'not_requested') OR
      ("mode" = 'false_positive' AND "exclusion_hours" IN (24, 168) AND "exclusion_status" IN ('pending', 'applied', 'failed'))
    ),
    CONSTRAINT "cloudflare_block_operations_item_document_object" CHECK (
      jsonb_typeof("item_document") = 'object' AND pg_column_size("item_document") <= 16384
    ),
    CONSTRAINT "cloudflare_block_operations_fields_bounded" CHECK (
      char_length("tenant_id") BETWEEN 1 AND 128 AND char_length("item_id") BETWEEN 1 AND 128
      AND char_length("actor_id") BETWEEN 1 AND 256 AND char_length("justification") BETWEEN 8 AND 1000
    )
);

CREATE INDEX "cloudflare_block_operations_tenant_updated_idx"
  ON "cloudflare_block_operations" ("tenant_id", "updated_at" DESC);

CREATE TABLE "cloudflare_ip_exclusions" (
    "id" BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    "tenant_id" TEXT NOT NULL,
    "ip" INET NOT NULL,
    "justification" TEXT NOT NULL,
    "actor_id" TEXT NOT NULL,
    "created_at" TIMESTAMPTZ(3) NOT NULL,
    "expires_at" TIMESTAMPTZ(3) NOT NULL,
    CONSTRAINT "cloudflare_ip_exclusions_expiry_valid" CHECK ("expires_at" > "created_at"),
    CONSTRAINT "cloudflare_ip_exclusions_fields_bounded" CHECK (
      char_length("tenant_id") BETWEEN 1 AND 128 AND char_length("actor_id") BETWEEN 1 AND 256
      AND char_length("justification") BETWEEN 8 AND 1000
    )
);

CREATE INDEX "cloudflare_ip_exclusions_active_lookup_idx"
  ON "cloudflare_ip_exclusions" ("tenant_id", "ip", "expires_at" DESC);

CREATE FUNCTION "b89_cloudflare_exclusions_append_only"() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'cloudflare_ip_exclusions is append-only';
END;
$$;

CREATE TRIGGER "cloudflare_ip_exclusions_append_only_trigger"
  BEFORE UPDATE OR DELETE ON "cloudflare_ip_exclusions"
  FOR EACH ROW EXECUTE FUNCTION "b89_cloudflare_exclusions_append_only"();

COMMIT;
