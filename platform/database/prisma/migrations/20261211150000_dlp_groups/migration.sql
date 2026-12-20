BEGIN;
ALTER TABLE dlp_policies ADD COLUMN generation integer NOT NULL DEFAULT 0;
UPDATE dlp_policies SET generation = revision;
CREATE SEQUENCE dlp_generation AS integer;
SELECT setval('dlp_generation', greatest(1, (SELECT coalesce(max(revision),0) FROM dlp_policies),
 (SELECT coalesce(max(applied_revision),0) FROM dlp_endpoints)));
CREATE FUNCTION stamp_dlp_publication() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 NEW.generation := nextval('dlp_generation');
 RETURN NEW;
END $$;
CREATE TRIGGER stamp_policy BEFORE INSERT OR UPDATE ON dlp_policies FOR EACH ROW EXECUTE FUNCTION stamp_dlp_publication();
CREATE TABLE dlp_groups (
 tenant_id text NOT NULL, id text NOT NULL, name varchar(80) NOT NULL,
 archived boolean NOT NULL DEFAULT false, metadata_revision integer NOT NULL DEFAULT 0,
 document jsonb, generation integer NOT NULL DEFAULT 0, updated_at timestamptz NOT NULL DEFAULT now(),
 updated_by text NOT NULL, PRIMARY KEY (tenant_id,id)
);
CREATE UNIQUE INDEX dlp_group_name ON dlp_groups (tenant_id, lower(name)) WHERE NOT archived;
ALTER TABLE dlp_endpoints ADD COLUMN group_id text, ADD COLUMN assignment_revision integer NOT NULL DEFAULT 0,
 ADD FOREIGN KEY (tenant_id,group_id) REFERENCES dlp_groups(tenant_id,id);
CREATE INDEX dlp_group_members ON dlp_endpoints (tenant_id,group_id);
CREATE VIEW dlp_effective_policy AS
 SELECT e.id,e.tenant_id,e.group_id,coalesce(g.document,p.document) AS document,
 greatest(e.assignment_revision,coalesce(g.generation,0),case when g.document IS NULL then coalesce(p.generation,0) else g.generation end) AS revision,
 coalesce(g.updated_at,p.updated_at,e.created_at) AS updated_at
 FROM dlp_endpoints e LEFT JOIN dlp_groups g ON g.tenant_id=e.tenant_id AND g.id=e.group_id
 LEFT JOIN dlp_policies p ON p.tenant_id=e.tenant_id;
-- Serialize infrequent policy and membership writes before allocating delivery generations.
CREATE FUNCTION lock_dlp_policy_change() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 PERFORM pg_advisory_xact_lock(174641, 1);
 RETURN NULL;
END $$;
CREATE TRIGGER serialize_base_policy BEFORE INSERT OR UPDATE ON dlp_policies
 FOR EACH STATEMENT EXECUTE FUNCTION lock_dlp_policy_change();
CREATE TRIGGER serialize_group_policy BEFORE INSERT OR UPDATE ON dlp_groups
 FOR EACH STATEMENT EXECUTE FUNCTION lock_dlp_policy_change();
CREATE TRIGGER serialize_group_assignment BEFORE UPDATE OF group_id ON dlp_endpoints
 FOR EACH STATEMENT EXECUTE FUNCTION lock_dlp_policy_change();

CREATE TABLE dlp_group_publications (
 tenant_id text NOT NULL, group_id text NOT NULL, generation integer NOT NULL,
 document jsonb, published_by text NOT NULL, published_at timestamptz NOT NULL,
 PRIMARY KEY(tenant_id,group_id,generation),
 FOREIGN KEY(tenant_id,group_id) REFERENCES dlp_groups(tenant_id,id)
);
CREATE FUNCTION record_dlp_group_publication() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 INSERT INTO dlp_group_publications VALUES
 (NEW.tenant_id, NEW.id, NEW.generation, NEW.document, NEW.updated_by, NEW.updated_at);
 RETURN NEW;
END $$;
CREATE TRIGGER group_publication AFTER UPDATE OF document ON dlp_groups
 FOR EACH ROW EXECUTE FUNCTION record_dlp_group_publication();
ALTER TABLE dlp_groups ADD COLUMN draft jsonb, ADD COLUMN draft_revision integer NOT NULL DEFAULT 0;
CREATE FUNCTION dlp_group_scope(t text,g text) RETURNS text LANGUAGE sql STABLE AS $$
 SELECT md5(coalesce(string_agg(id || ':' || assignment_revision::text, ',' ORDER BY id),''))
 FROM dlp_endpoints WHERE tenant_id=t AND group_id=g AND revoked_at IS NULL
$$;
COMMIT;
