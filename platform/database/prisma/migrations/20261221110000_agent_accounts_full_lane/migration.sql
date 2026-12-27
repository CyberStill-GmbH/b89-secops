-- N21 · carril «Analista completo» (`full`) por defecto para Grok, Duet y Dot.
-- Si el registro ya importó a los agentes de fábrica con su carril acotado de antes, pasan a `full`.
-- Solo las filas que siguen en su carril de fábrica: un cambio hecho desde la consola se respeta.
-- Audit sigue en `auditor`. Sube la revisión para que el CAS de la consola vea el cambio.
BEGIN;

UPDATE "agent_accounts"
SET "lane" = 'full',
    "revision" = "revision" + 1,
    "updated_at" = CURRENT_TIMESTAMP
WHERE "deleted_at" IS NULL
  AND (
    ("agent_id" = 'grok@b89.io' AND "lane" = 'l2_p1p2') OR
    ("agent_id" = 'duet@b89.io' AND "lane" = 'l1_p3p4') OR
    ("agent_id" = 'dot@b89.io' AND "lane" = 'hygiene')
  );

COMMIT;
