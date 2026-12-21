-- RabbitDLP (docs/10 · N22): secretos CONOCIDOS de cada equipo, durables entre reinicios del API.
-- Un hallazgo en reposo solo alerta si trae al menos una clave que aquí no existe; el reescaneo y el
-- mismo secreto copiado en otro archivo no vuelven a alertar. `secret_key` es la clave opaca
-- `dlp-secret:<hash>` (hash de tenant + equipo + huella HMAC del valor, o detector + ruta en agentes
-- anteriores): no contiene el secreto ni la ruta en claro.
BEGIN;

CREATE TABLE "dlp_known_secrets" (
  "tenant_id" TEXT NOT NULL,
  "secret_key" TEXT NOT NULL,
  "first_seen_at" TIMESTAMPTZ(3) NOT NULL,
  "first_event_record_id" TEXT,
  CONSTRAINT "dlp_known_secrets_pkey" PRIMARY KEY ("tenant_id", "secret_key"),
  CONSTRAINT "dlp_known_secrets_key_check" CHECK ("secret_key" ~ '^dlp-secret:[0-9a-f]{40}$')
);

-- Los secretos que ya alertaron antes de esta tabla siguen siendo conocidos: sin este relleno, el
-- primer reescaneo tras el despliegue repetiría todas las alertas DLP abiertas o cerradas.
INSERT INTO "dlp_known_secrets" ("tenant_id", "secret_key", "first_seen_at", "first_event_record_id")
SELECT DISTINCT ON (a."tenant_id", k."key") a."tenant_id", k."key", a."occurred_at", a."event_record_id"::text
  FROM "soc_alerts" a
 CROSS JOIN LATERAL unnest(a."entity_keys") AS k("key")
 WHERE k."key" ~ '^dlp-secret:[0-9a-f]{40}$'
 ORDER BY a."tenant_id", k."key", a."occurred_at" ASC
ON CONFLICT DO NOTHING;

COMMIT;
