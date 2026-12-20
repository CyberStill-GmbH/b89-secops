BEGIN;

-- RabbitDLP: un instalador para varios equipos (docs/33).
-- La descarga de un clic emite una clave de instalación con tope de equipos y vencimiento (como
-- máximo 7 días), revocable. Cada equipo que se inscribe con ella consume un cupo y recibe su
-- propia credencial (fila nueva en dlp_endpoints, política base, sin grupo). Solo se guarda el
-- SHA-256 de la clave.
CREATE TABLE "dlp_provisioning_keys" (
  "tenant_id" TEXT NOT NULL,
  "id" TEXT NOT NULL,
  "token_hash" TEXT NOT NULL,
  "target" VARCHAR(16) NOT NULL,
  "max_enrollments" INTEGER NOT NULL,
  "enrollments" INTEGER NOT NULL DEFAULT 0,
  "expires_at" TIMESTAMPTZ(3) NOT NULL,
  "revoked_at" TIMESTAMPTZ(3),
  "created_by" TEXT NOT NULL,
  "created_at" TIMESTAMPTZ(3) NOT NULL,
  CONSTRAINT "dlp_provisioning_keys_pkey" PRIMARY KEY ("tenant_id", "id"),
  CONSTRAINT "dlp_provisioning_keys_token_hash_key" UNIQUE ("token_hash"),
  CONSTRAINT "dlp_provisioning_keys_bounds" CHECK (
    "max_enrollments" BETWEEN 1 AND 1000
    AND "enrollments" BETWEEN 0 AND "max_enrollments"
    AND "expires_at" > "created_at"
    AND "expires_at" <= "created_at" + INTERVAL '7 days'
  )
);

CREATE INDEX "dlp_provisioning_keys_tenant_created_idx"
  ON "dlp_provisioning_keys" ("tenant_id", "created_at" DESC);

-- Qué clave de instalación usó cada equipo (auditoría y conteo en la consola).
ALTER TABLE "dlp_endpoints" ADD COLUMN "provisioning_key_id" TEXT;

COMMIT;
