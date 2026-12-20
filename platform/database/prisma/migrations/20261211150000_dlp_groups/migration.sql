BEGIN;

-- RabbitDLP · políticas por grupo de equipos (docs/32-rabbitdlp-politicas-por-grupo.md).
--
-- Cada equipo pertenece como máximo a un grupo; sin grupo («Sin asignar») recibe la política base
-- de `dlp_policies`. Un grupo hereda la base hasta su primera publicación propia y puede volver a
-- heredarla publicando `document = NULL`.
--
-- Revisión de entrega: el agente detecta cambios comparando revisiones, así que la que recibe un
-- equipo debe crecer siempre, también al cambiar de grupo (Finanzas v12 → Ventas v2 no puede bajar).
-- La secuencia `dlp_generation` numera publicaciones de la base, de grupos y traslados de equipos;
-- la revisión efectiva es la mayor de las tres que le aplican (vista `dlp_effective_policy`).

-- Base: la columna `revision` sigue siendo la editorial (control optimista de la consola);
-- `generation` es la que se entrega. Al migrar coinciden: los agentes no vuelven a aplicar nada.
ALTER TABLE "dlp_policies" ADD COLUMN "generation" INTEGER NOT NULL DEFAULT 0;
UPDATE "dlp_policies" SET "generation" = "revision";

CREATE SEQUENCE "dlp_generation" AS INTEGER;
SELECT setval('dlp_generation', greatest(1,
  (SELECT coalesce(max("revision"), 0) FROM "dlp_policies"),
  (SELECT coalesce(max("applied_revision"), 0) FROM "dlp_endpoints")));

CREATE FUNCTION stamp_dlp_publication() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  NEW."generation" := nextval('dlp_generation');
  RETURN NEW;
END
$$;
CREATE TRIGGER "stamp_policy" BEFORE INSERT OR UPDATE ON "dlp_policies"
  FOR EACH ROW EXECUTE FUNCTION stamp_dlp_publication();

CREATE TABLE "dlp_groups" (
  "tenant_id" TEXT NOT NULL,
  "id" TEXT NOT NULL,
  "name" VARCHAR(80) NOT NULL,
  "archived" BOOLEAN NOT NULL DEFAULT false,
  "metadata_revision" INTEGER NOT NULL DEFAULT 0,
  -- NULL = hereda la base.
  "document" JSONB,
  "generation" INTEGER NOT NULL DEFAULT 0,
  "draft" JSONB,
  "draft_revision" INTEGER NOT NULL DEFAULT 0,
  "updated_at" TIMESTAMPTZ NOT NULL DEFAULT now(),
  "updated_by" TEXT NOT NULL,
  PRIMARY KEY ("tenant_id", "id"),
  CONSTRAINT "dlp_groups_name_present" CHECK (length(btrim("name")) > 0)
);
CREATE UNIQUE INDEX "dlp_group_name" ON "dlp_groups" ("tenant_id", lower("name")) WHERE NOT "archived";

ALTER TABLE "dlp_endpoints"
  ADD COLUMN "group_id" TEXT,
  ADD COLUMN "assignment_revision" INTEGER NOT NULL DEFAULT 0,
  ADD CONSTRAINT "dlp_endpoints_group_fkey" FOREIGN KEY ("tenant_id", "group_id")
    REFERENCES "dlp_groups" ("tenant_id", "id") ON DELETE NO ACTION ON UPDATE NO ACTION;
CREATE INDEX "dlp_group_members" ON "dlp_endpoints" ("tenant_id", "group_id");

-- Lo que recibe cada equipo. La acusación de recibo (`acknowledgePolicy`) exige esta revisión.
CREATE VIEW "dlp_effective_policy" AS
SELECT e."id", e."tenant_id", e."group_id",
       coalesce(g."document", p."document") AS "document",
       greatest(e."assignment_revision", coalesce(g."generation", 0),
                CASE WHEN g."document" IS NULL THEN coalesce(p."generation", 0) ELSE g."generation" END)
         AS "revision",
       coalesce(CASE WHEN g."document" IS NULL THEN p."updated_at" ELSE g."updated_at" END, e."created_at")
         AS "updated_at",
       coalesce(CASE WHEN g."document" IS NULL THEN p."updated_by" ELSE g."updated_by" END, '')
         AS "updated_by"
  FROM "dlp_endpoints" e
  LEFT JOIN "dlp_groups" g ON g."tenant_id" = e."tenant_id" AND g."id" = e."group_id"
  LEFT JOIN "dlp_policies" p ON p."tenant_id" = e."tenant_id";

-- Publicaciones y traslados son poco frecuentes: se serializan para que la numeración y la huella
-- de membresía que vio la vista previa sean consistentes al confirmar.
CREATE FUNCTION lock_dlp_policy_change() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  PERFORM pg_advisory_xact_lock(174641, 1);
  RETURN NULL;
END
$$;
CREATE TRIGGER "serialize_base_policy" BEFORE INSERT OR UPDATE ON "dlp_policies"
  FOR EACH STATEMENT EXECUTE FUNCTION lock_dlp_policy_change();
CREATE TRIGGER "serialize_group_policy" BEFORE INSERT OR UPDATE ON "dlp_groups"
  FOR EACH STATEMENT EXECUTE FUNCTION lock_dlp_policy_change();
CREATE TRIGGER "serialize_group_assignment" BEFORE UPDATE OF "group_id" ON "dlp_endpoints"
  FOR EACH STATEMENT EXECUTE FUNCTION lock_dlp_policy_change();

-- Historial inmutable: cada publicación de un grupo (propia o vuelta a heredar).
CREATE TABLE "dlp_group_publications" (
  "tenant_id" TEXT NOT NULL,
  "group_id" TEXT NOT NULL,
  "generation" INTEGER NOT NULL,
  "document" JSONB,
  "published_by" TEXT NOT NULL,
  "published_at" TIMESTAMPTZ NOT NULL,
  PRIMARY KEY ("tenant_id", "group_id", "generation"),
  FOREIGN KEY ("tenant_id", "group_id") REFERENCES "dlp_groups" ("tenant_id", "id")
    ON DELETE NO ACTION ON UPDATE NO ACTION
);
CREATE FUNCTION record_dlp_group_publication() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  INSERT INTO "dlp_group_publications"
    ("tenant_id", "group_id", "generation", "document", "published_by", "published_at")
  VALUES (NEW."tenant_id", NEW."id", NEW."generation", NEW."document", NEW."updated_by", NEW."updated_at");
  RETURN NEW;
END
$$;
CREATE TRIGGER "group_publication" AFTER UPDATE OF "document" ON "dlp_groups"
  FOR EACH ROW EXECUTE FUNCTION record_dlp_group_publication();

-- Huella de la membresía (incluye claves de enrolamiento pendientes que nombran el grupo).
CREATE FUNCTION dlp_group_scope(p_tenant_id TEXT, p_group_id TEXT) RETURNS TEXT
LANGUAGE sql STABLE AS $$
  SELECT md5(coalesce(string_agg("id" || ':' || "assignment_revision"::text, ',' ORDER BY "id"), ''))
    FROM "dlp_endpoints"
   WHERE "tenant_id" = p_tenant_id AND "group_id" = p_group_id AND "revoked_at" IS NULL
$$;

COMMIT;
