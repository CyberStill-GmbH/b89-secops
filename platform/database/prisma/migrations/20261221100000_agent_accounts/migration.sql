-- Registro de cuentas de agente de la pasarela MCP (N17/N21, docs/soc-learning/36 §Registro).
-- Una fila por agente (`grok@b89.io`, …). Solo el hash scrypt del secreto: el valor vive en AWS
-- Secrets Manager (`b89-secops/agent-gateway/<agente>`) y se muestra una sola vez en la consola.
-- `previous_secret_hash` sostiene la ventana de gracia de la rotación automática. Baja lógica
-- (`deleted_at`): una cuenta borrada conserva su fila para la auditoría y su id no se reutiliza.
-- El arriendo de rotación (`rotation_lease_*`) evita que dos procesos roten el mismo agente.
BEGIN;

CREATE TABLE "agent_accounts" (
  "agent_id" TEXT NOT NULL,
  "display_name" TEXT NOT NULL,
  "lane" TEXT NOT NULL,
  "enabled" BOOLEAN NOT NULL,
  "source" TEXT NOT NULL,
  "secret_hash" TEXT NOT NULL,
  "previous_secret_hash" TEXT,
  "previous_secret_valid_until" TIMESTAMPTZ(3),
  "secret_created_at" TIMESTAMPTZ(3) NOT NULL,
  "secret_rotated_at" TIMESTAMPTZ(3) NOT NULL,
  "secret_name" TEXT,
  "secret_arn" TEXT,
  "rotation_days" INTEGER,
  "last_used_at" TIMESTAMPTZ(3),
  "created_by" TEXT NOT NULL,
  "created_at" TIMESTAMPTZ(3) NOT NULL,
  "updated_at" TIMESTAMPTZ(3) NOT NULL,
  "deleted_at" TIMESTAMPTZ(3),
  "revision" INTEGER NOT NULL DEFAULT 0,
  "rotation_lease_owner" TEXT,
  "rotation_lease_until" TIMESTAMPTZ(3),
  CONSTRAINT "agent_accounts_pkey" PRIMARY KEY ("agent_id"),
  CONSTRAINT "agent_accounts_id_check" CHECK ("agent_id" ~ '^[a-z][a-z0-9-]{1,30}@b89\.io$'),
  CONSTRAINT "agent_accounts_name_check" CHECK (char_length("display_name") BETWEEN 2 AND 60),
  -- Carriles extensibles: el API valida el catálogo; aquí solo la forma.
  CONSTRAINT "agent_accounts_lane_check" CHECK ("lane" ~ '^[a-z][a-z0-9_]{1,31}$'),
  CONSTRAINT "agent_accounts_source_check" CHECK ("source" IN ('env', 'console')),
  CONSTRAINT "agent_accounts_hash_check" CHECK ("secret_hash" LIKE '$scrypt$%'),
  CONSTRAINT "agent_accounts_previous_hash_check" CHECK (
    "previous_secret_hash" IS NULL OR "previous_secret_hash" LIKE '$scrypt$%'),
  CONSTRAINT "agent_accounts_rotation_check" CHECK (
    "rotation_days" IS NULL OR "rotation_days" BETWEEN 0 AND 365),
  CONSTRAINT "agent_accounts_revision_check" CHECK ("revision" >= 0)
);

-- BEGIN managed import
-- Un solo registro (N21): las cuentas que el registro anterior (`managed_soc_agents`, migración
-- 20261220235000) haya creado pasan aquí. Nivel → carril: L3 → full, L2 → l2_p1p2, L1 → l1_p3p4,
-- Lectura → lectura. El hash se conserva: ambos registros usan el mismo formato scrypt
-- (el mismo generador de hash del API), así que el secreto ya entregado sigue valiendo. Sin secreto en
-- Secrets Manager todavía (`secret_name` nulo): la primera rotación lo crea. Se omiten (y quedan
-- en la tabla anterior) los ids fuera del formato `nombre@b89.io` o con un hash que no sea scrypt.
-- La tabla anterior se conserva sin uso.
INSERT INTO "agent_accounts" (
  "agent_id", "display_name", "lane", "enabled", "source", "secret_hash",
  "secret_created_at", "secret_rotated_at", "created_by", "created_at", "updated_at", "revision"
)
SELECT DISTINCT ON (m."email")
  m."email",
  CASE WHEN char_length(m."name") BETWEEN 2 AND 60 THEN m."name"
       ELSE left(split_part(m."email", '@', 1), 60) END,
  CASE m."tier" WHEN 'L3' THEN 'full' WHEN 'L2' THEN 'l2_p1p2' WHEN 'L1' THEN 'l1_p3p4'
       ELSE 'lectura' END,
  m."enabled",
  'console',
  m."secret_hash",
  CURRENT_TIMESTAMP, CURRENT_TIMESTAMP,
  'migration:managed_soc_agents',
  CURRENT_TIMESTAMP, CURRENT_TIMESTAMP,
  0
FROM "managed_soc_agents" m
WHERE m."email" ~ '^[a-z][a-z0-9-]{1,30}@b89\.io$'
  AND m."secret_hash" ~ '^\$scrypt\$ln=[0-9]{1,2},r=[0-9]{1,2},p=[0-9]{1,2}\$'
ORDER BY m."email", m."revision" DESC
ON CONFLICT ("agent_id") DO NOTHING;
-- END managed import

COMMIT;
