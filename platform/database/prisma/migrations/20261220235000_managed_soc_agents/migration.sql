BEGIN;
CREATE TABLE managed_soc_agents (
  tenant_id TEXT NOT NULL, email TEXT NOT NULL, subject_id TEXT NOT NULL,
  name TEXT NOT NULL, tier TEXT NOT NULL CHECK (tier IN ('L1','L2','L3','Lectura')),
  secret_hash TEXT NOT NULL, enabled BOOLEAN NOT NULL DEFAULT true,
  revision INTEGER NOT NULL DEFAULT 1, PRIMARY KEY (tenant_id, email)
);
CREATE UNIQUE INDEX managed_soc_agents_tenant_id_subject_id_key ON managed_soc_agents(tenant_id,subject_id);
CREATE INDEX managed_soc_agents_tenant_id_tier_enabled_subject_id_idx ON managed_soc_agents(tenant_id,tier,enabled,subject_id);
COMMIT;
