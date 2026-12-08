BEGIN;

-- Versión y plataforma del agente RabbitDLP, informadas en cada petición del agente
-- (cabeceras X-RabbitDLP-Agent-Version y X-RabbitDLP-Platform, tomadas del manifest.json del
-- paquete instalado). Base de las actualizaciones automáticas: la consola sabe qué versión corre
-- cada equipo. Un agente antiguo no envía las cabeceras y deja el último valor conocido.
ALTER TABLE "dlp_endpoints"
  ADD COLUMN "agent_version" VARCHAR(48),
  ADD COLUMN "agent_platform" VARCHAR(16),
  ADD COLUMN "agent_version_reported_at" TIMESTAMPTZ(3),
  ADD CONSTRAINT "dlp_endpoints_agent_platform_known" CHECK (
    "agent_platform" IS NULL OR "agent_platform" IN
      ('windows-x64', 'windows-arm64', 'macos-x64', 'macos-arm64', 'linux-x64', 'linux-arm64')
  ),
  ADD CONSTRAINT "dlp_endpoints_agent_version_coherent" CHECK (
    ("agent_version" IS NULL) = ("agent_version_reported_at" IS NULL)
  );

COMMIT;
