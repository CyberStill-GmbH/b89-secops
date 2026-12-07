BEGIN;

-- Estado de revisión por tenant e IP, independiente de la whitelist. Cada edición genera además
-- un evento en la cadena de auditoría append-only de B89.
CREATE TABLE "cloudflare_ip_reviews" (
    "tenant_id" TEXT NOT NULL,
    "ip" INET NOT NULL,
    "state" VARCHAR(20) NOT NULL,
    "comment" VARCHAR(1000) NOT NULL,
    "revision" INTEGER NOT NULL DEFAULT 1,
    "updated_by" TEXT NOT NULL,
    "updated_at" TIMESTAMPTZ(3) NOT NULL,
    "expires_at" TIMESTAMPTZ(3) NOT NULL,
    CONSTRAINT "cloudflare_ip_reviews_pkey" PRIMARY KEY ("tenant_id", "ip"),
    CONSTRAINT "cloudflare_ip_reviews_state_valid" CHECK ("state" IN ('legitimate', 'investigating', 'suspicious')),
    CONSTRAINT "cloudflare_ip_reviews_revision_positive" CHECK ("revision" >= 1),
    CONSTRAINT "cloudflare_ip_reviews_comment_bounded" CHECK (char_length(btrim("comment")) BETWEEN 2 AND 1000),
    CONSTRAINT "cloudflare_ip_reviews_expiry_bounded" CHECK (
        "expires_at" > "updated_at" AND "expires_at" <= "updated_at" + INTERVAL '90 days'
    ),
    CONSTRAINT "cloudflare_ip_reviews_identity_bounded" CHECK (
        char_length("tenant_id") BETWEEN 1 AND 128
        AND char_length("updated_by") BETWEEN 1 AND 256
    )
);

CREATE INDEX "cloudflare_ip_reviews_tenant_expiry_idx"
    ON "cloudflare_ip_reviews" ("tenant_id", "expires_at", "updated_at" DESC);

COMMIT;
