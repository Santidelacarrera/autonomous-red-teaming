-- Supabase provisioning for art-sim, run as `postgres` AFTER the schema (migrations through 0011,
-- e.g. `scripts/run_migrations.py upgrade head` or `alembic upgrade head --sql`).
-- Differs from deploy/postgres/app-role.sql because Supabase's `postgres` is not a superuser
-- (it cannot name SUPERUSER/REPLICATION/BYPASSRLS, set role-level custom GUCs, or revoke CONNECT
-- from PUBLIC without breaking Supabase's own roles) and because Supabase exposes `public` to its
-- Data API roles. Pass the password as a SCRAM-SHA-256 verifier so the plaintext never travels:
--   psql "$OWNER_DSN" -v ON_ERROR_STOP=1 -v app_verifier="SCRAM-SHA-256$4096:..." -f deploy/supabase/provision.sql

-- 1) art-sim never uses the Data API: no anon/authenticated/service_role access to its tables.
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM anon, authenticated, service_role;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM anon, authenticated, service_role;
ALTER DEFAULT PRIVILEGES FOR ROLE postgres IN SCHEMA public REVOKE ALL ON TABLES FROM anon, authenticated, service_role;
ALTER DEFAULT PRIVILEGES FOR ROLE postgres IN SCHEMA public REVOKE ALL ON SEQUENCES FROM anon, authenticated, service_role;
ALTER DEFAULT PRIVILEGES FOR ROLE postgres IN SCHEMA public REVOKE ALL ON FUNCTIONS FROM anon, authenticated, service_role;
-- Only the owner reads alembic_version: RLS with no policy denies everyone else.
ALTER TABLE alembic_version ENABLE ROW LEVEL SECURITY;

-- 2) The unprivileged application role (a non-superuser creator cannot grant it bypass attributes).
SELECT format('CREATE ROLE artsim_app LOGIN NOCREATEDB NOCREATEROLE NOINHERIT PASSWORD %L', :'app_verifier')
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'artsim_app') \gexec
SELECT format('ALTER ROLE artsim_app PASSWORD %L', :'app_verifier') \gexec
ALTER ROLE artsim_app SET statement_timeout = '30s';
GRANT CONNECT ON DATABASE postgres TO artsim_app;
GRANT USAGE ON SCHEMA public TO artsim_app;
REVOKE CREATE ON SCHEMA public FROM artsim_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON
  simulation_runs, workflow_checkpoints, audit_events, api_idempotency, worker_leases,
  simulation_results, simulation_reviews, inventory_assets, inventory_relationships,
  inventory_findings, usage_events, mesh_incidents, mesh_audit TO artsim_app;
GRANT SELECT, INSERT ON security_events, security_detections TO artsim_app;
GRANT SELECT, INSERT, UPDATE ON security_incidents TO artsim_app;
GRANT SELECT ON security_replay_tombstones, security_retention_receipts TO artsim_app;
-- Remove broad grants inherited from an earlier default-privileges provisioning.
REVOKE UPDATE, DELETE ON security_events, security_detections FROM artsim_app;
REVOKE DELETE ON security_incidents FROM artsim_app;
REVOKE INSERT, UPDATE, DELETE ON security_replay_tombstones, security_retention_receipts FROM artsim_app;
REVOKE ALL ON alembic_version FROM artsim_app;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO artsim_app;
ALTER DEFAULT PRIVILEGES FOR ROLE postgres IN SCHEMA public GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO artsim_app;
ALTER DEFAULT PRIVILEGES FOR ROLE postgres IN SCHEMA public GRANT USAGE, SELECT ON SEQUENCES TO artsim_app;

-- 3) Fail loudly if the tenant boundary's assumptions do not hold.
DO $do$ BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'artsim_app'
             AND (rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolreplication)) THEN
    RAISE EXCEPTION 'artsim_app is privileged; row-level security would not apply to it';
  END IF;
END $do$;
