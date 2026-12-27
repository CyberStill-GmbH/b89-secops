BEGIN;

-- Estado del cifrado al salir que informa cada equipo en su acuse (`egressProtection`). Permite ver
-- en la consola qué equipo no cifra y por qué. NULL: el agente nunca lo informó.
ALTER TABLE "dlp_endpoints"
  ADD COLUMN "egress_protection_status" VARCHAR(16),
  ADD COLUMN "egress_protection_code" VARCHAR(48),
  ADD COLUMN "egress_protection_checked_at" TIMESTAMPTZ(3),
  ADD CONSTRAINT "dlp_endpoints_egress_protection_known" CHECK (
    "egress_protection_status" IS NULL OR "egress_protection_status" IN
      ('disabled', 'active', 'error', 'not-applicable')
  ),
  ADD CONSTRAINT "dlp_endpoints_egress_protection_coherent" CHECK (
    ("egress_protection_status" IS NULL) = ("egress_protection_checked_at" IS NULL)
  );

COMMIT;
