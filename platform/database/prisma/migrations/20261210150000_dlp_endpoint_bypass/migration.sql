BEGIN;

-- Permiso temporal (bypass) de RabbitDLP por equipo. Un administrador con `dlp.configure`
-- suspende durante un tiempo acotado el control USB, la cuarentena o ambos en un solo equipo.
-- Hay como máximo un permiso por equipo: conceder otro lo reemplaza. El agente lo recibe con la
-- política, lo aplica con su reloj local y vuelve a aplicar los controles al vencer aunque pierda
-- la conexión. Concesión y retirada quedan en la auditoría append-only; aquí solo el estado vigente.
ALTER TABLE "dlp_endpoints"
  ADD COLUMN "bypass_id" TEXT,
  ADD COLUMN "bypass_controls" TEXT[],
  ADD COLUMN "bypass_reason" VARCHAR(500),
  ADD COLUMN "bypass_granted_by" TEXT,
  ADD COLUMN "bypass_granted_at" TIMESTAMPTZ(3),
  ADD COLUMN "bypass_expires_at" TIMESTAMPTZ(3),
  ADD COLUMN "bypass_ended_at" TIMESTAMPTZ(3),
  ADD COLUMN "bypass_acknowledged_at" TIMESTAMPTZ(3),
  ADD CONSTRAINT "dlp_endpoints_bypass_coherent" CHECK (
    ("bypass_id" IS NULL) = ("bypass_controls" IS NULL)
    AND ("bypass_id" IS NULL) = ("bypass_reason" IS NULL)
    AND ("bypass_id" IS NULL) = ("bypass_granted_by" IS NULL)
    AND ("bypass_id" IS NULL) = ("bypass_granted_at" IS NULL)
    AND ("bypass_id" IS NULL) = ("bypass_expires_at" IS NULL)
    AND ("bypass_id" IS NOT NULL OR ("bypass_ended_at" IS NULL AND "bypass_acknowledged_at" IS NULL))
  ),
  ADD CONSTRAINT "dlp_endpoints_bypass_bounded" CHECK (
    "bypass_id" IS NULL OR (
      "bypass_id" ~ '^[0-9a-f-]{36}$'
      AND cardinality("bypass_controls") BETWEEN 1 AND 2
      AND "bypass_controls" <@ ARRAY['usb', 'quarantine']::TEXT[]
      AND "bypass_expires_at" > "bypass_granted_at"
      AND "bypass_expires_at" <= "bypass_granted_at" + INTERVAL '8 hours'
    )
  );

COMMIT;
