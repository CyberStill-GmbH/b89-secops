BEGIN;

-- RabbitDLP: instalación de un clic (docs/33).
--
-- 1. Datos del equipo que declara el instalador: alias visible (separado del hostname real),
--    sistema, arquitectura y tipo de chasis ('unknown' si la detección no es concluyente).
-- 2. Origen de la autorización: 'console' (clave creada en la consola) o 'download' (autorización
--    de un solo uso emitida al descargar el instalador). Ninguna es una credencial global: ambas son
--    filas de un solo uso y con vencimiento que se canjean por la credencial propia del equipo.
-- 3. Primer contacto autenticado (con la credencial del equipo) y el aviso de Teams «equipo
--    conectado», independiente de la cola de alertas del SOC. La clave primaria deduplica el aviso.
ALTER TABLE "dlp_endpoints"
  ADD COLUMN "display_name" VARCHAR(64),
  ADD COLUMN "os_family" VARCHAR(16),
  ADD COLUMN "os_version" VARCHAR(64),
  ADD COLUMN "architecture" VARCHAR(16),
  ADD COLUMN "chassis_type" VARCHAR(16),
  ADD COLUMN "enrollment_source" VARCHAR(16) NOT NULL DEFAULT 'console',
  ADD COLUMN "first_contact_at" TIMESTAMPTZ(3),
  ADD CONSTRAINT "dlp_endpoints_device_facts" CHECK (
    ("os_family" IS NULL OR "os_family" IN ('windows', 'macos', 'linux', 'unknown'))
    AND ("architecture" IS NULL OR "architecture" IN ('x64', 'arm64', 'x86', 'unknown'))
    AND ("chassis_type" IS NULL OR "chassis_type" IN ('desktop', 'laptop', 'tablet', 'server', 'virtual', 'unknown'))
    AND "enrollment_source" IN ('console', 'download')
    AND ("display_name" IS NULL OR char_length(btrim("display_name")) BETWEEN 1 AND 64)
  ),
  -- Una autorización de descarga nunca fija grupo: el equipo nace con la política base y solo
  -- un administrador lo mueve de grupo después.
  ADD CONSTRAINT "dlp_endpoints_download_base_policy" CHECK (
    "enrollment_source" <> 'download' OR "enrolled_at" IS NOT NULL OR "group_id" IS NULL
  );

-- Los equipos ya inscritos no son «nuevos»: sin este relleno el despliegue enviaría un aviso
-- de conexión por cada equipo existente.
UPDATE "dlp_endpoints"
   SET "first_contact_at" = COALESCE("last_seen_at", "enrolled_at")
 WHERE "enrolled_at" IS NOT NULL;

CREATE TABLE "dlp_lifecycle_notices" (
  "tenant_id" TEXT NOT NULL,
  "endpoint_id" TEXT NOT NULL,
  "kind" VARCHAR(32) NOT NULL,
  "state" VARCHAR(16) NOT NULL DEFAULT 'pending',
  "attempts" INTEGER NOT NULL DEFAULT 0,
  "next_attempt_at" TIMESTAMPTZ(3) NOT NULL,
  "lease_owner" TEXT,
  "lease_until" TIMESTAMPTZ(3),
  "sent_at" TIMESTAMPTZ(3),
  "last_error" VARCHAR(64),
  "created_at" TIMESTAMPTZ(3) NOT NULL,
  CONSTRAINT "dlp_lifecycle_notices_pkey" PRIMARY KEY ("tenant_id", "endpoint_id", "kind"),
  CONSTRAINT "dlp_lifecycle_notices_kind" CHECK ("kind" IN ('endpoint-connected')),
  CONSTRAINT "dlp_lifecycle_notices_state" CHECK ("state" IN ('pending', 'sent', 'failed')),
  CONSTRAINT "dlp_lifecycle_notices_attempts" CHECK ("attempts" BETWEEN 0 AND 100),
  CONSTRAINT "dlp_lifecycle_notices_sent" CHECK (("state" = 'sent') = ("sent_at" IS NOT NULL))
);

CREATE INDEX "dlp_lifecycle_notices_due_idx"
  ON "dlp_lifecycle_notices" ("next_attempt_at")
  WHERE "state" = 'pending';

COMMIT;
