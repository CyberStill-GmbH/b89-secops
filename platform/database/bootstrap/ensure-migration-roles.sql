-- Roles que las migraciones nombran en ALTER ... OWNER y GRANT.
-- Idempotente. Lo aplican los arneses de CI y de prueba que migran como superusuario,
-- antes de `prisma migrate deploy`. Producción crea estos roles con bootstrap/roles.sql.
DO $roles$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'b89_migrator') THEN
    CREATE ROLE b89_migrator NOLOGIN;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'b89_soc_runtime') THEN
    CREATE ROLE b89_soc_runtime NOLOGIN;
  END IF;
END
$roles$;
