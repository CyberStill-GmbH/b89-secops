-- Pasarela MCP de agentes (N17, docs/soc-learning/36 §Cupos): contadores de cupo en ventana fija,
-- compartidos por todos los procesos del API y persistentes entre reinicios. Un contador por
-- (clave, inicio de ventana); la clave nombra el cupo y el sujeto (`agent:<sujeto>:writes_per_hour`,
-- `gateway:writes_per_hour`, `ip:<origen>:failed_auth_per_minute`). Sin datos de la credencial.
BEGIN;

CREATE TABLE "agent_rate_limit_counters" (
  "bucket_key" TEXT NOT NULL,
  "window_start" TIMESTAMPTZ(3) NOT NULL,
  "hits" INTEGER NOT NULL,
  "expires_at" TIMESTAMPTZ(3) NOT NULL,
  CONSTRAINT "agent_rate_limit_counters_pkey" PRIMARY KEY ("bucket_key", "window_start"),
  CONSTRAINT "agent_rate_limit_counters_key_check" CHECK (char_length("bucket_key") BETWEEN 1 AND 200),
  CONSTRAINT "agent_rate_limit_counters_hits_check" CHECK ("hits" >= 0),
  CONSTRAINT "agent_rate_limit_counters_window_check" CHECK ("expires_at" > "window_start")
);

CREATE INDEX "agent_rate_limit_counters_expires_idx" ON "agent_rate_limit_counters" ("expires_at");

COMMIT;
