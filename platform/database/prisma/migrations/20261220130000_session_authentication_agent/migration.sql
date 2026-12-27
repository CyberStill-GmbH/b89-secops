-- Pasarela MCP de agentes (N17, docs/soc-learning/36): el acceso de máquina de Grok, Duet y Dot
-- se registra como método `agent`, distinto del login interactivo.
BEGIN;

ALTER TABLE "access_sessions"
  DROP CONSTRAINT "access_sessions_authentication_method_known",
  ADD CONSTRAINT "access_sessions_authentication_method_known" CHECK (
    "authentication_method" IS NULL OR "authentication_method" IN ('entra', 'password', 'local', 'agent')
  );

COMMIT;
