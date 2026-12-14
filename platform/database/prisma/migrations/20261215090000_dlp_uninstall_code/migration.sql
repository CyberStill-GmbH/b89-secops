-- Código de desinstalación (docs/33): al revocar un equipo la consola emite un código de un solo uso.
-- Solo se guarda su SHA-256. El desinstalador del equipo lo presenta con la credencial del equipo y,
-- sin un código válido y vigente, RabbitDLP no se desinstala. Los intentos fallidos se cuentan
-- (bloqueo tras 10).
ALTER TABLE "dlp_endpoints"
  ADD COLUMN "uninstall_code_hash" CHAR(64),
  ADD COLUMN "uninstall_code_expires_at" TIMESTAMPTZ(3),
  ADD COLUMN "uninstall_code_used_at" TIMESTAMPTZ(3),
  ADD COLUMN "uninstall_code_attempts" INTEGER NOT NULL DEFAULT 0;
