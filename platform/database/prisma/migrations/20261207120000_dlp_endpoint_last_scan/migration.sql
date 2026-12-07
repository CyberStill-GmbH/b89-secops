BEGIN;

-- Último resumen de escaneo informado por el agente en el acuse de política. Solo contadores y
-- marcas de tiempo, normalizados por la API: nunca rutas, nombres de archivo ni contenido. Se
-- guarda aparte de la revisión aplicada y del último contacto para que la consola pueda
-- distinguir «Política al día» de la cobertura del escaneo.
ALTER TABLE "dlp_endpoints"
  ADD COLUMN "last_scan" JSONB,
  ADD COLUMN "last_scan_reported_at" TIMESTAMPTZ(3),
  ADD CONSTRAINT "dlp_endpoints_last_scan_bounded" CHECK (
    "last_scan" IS NULL OR (jsonb_typeof("last_scan") = 'object' AND pg_column_size("last_scan") <= 4096)
  ),
  ADD CONSTRAINT "dlp_endpoints_last_scan_coherent" CHECK (
    ("last_scan" IS NULL) = ("last_scan_reported_at" IS NULL)
  );

COMMIT;
