-- Provision the unprivileged application role that makes row-level security effective.
--
-- Row-level security (migration 0003) is ignored by a PostgreSQL superuser and by any role with
-- BYPASSRLS, so the API and workers must NOT connect as the schema owner or as `postgres`.
-- Run this once per database, AFTER `scripts/run_migrations.py upgrade head`, as the owner:
--
--   psql -v ON_ERROR_STOP=1 -d artsim \
--        -v app_role=artsim_app -v app_password="$ART_APP_DB_PASSWORD" \
--        -f deploy/postgres/app-role.sql
--
-- Then point ART_DATABASE_DSN (the API/worker secret) at that role. Keep the owner's DSN only in
-- ART_MIGRATION_DATABASE_DSN, readable by the migration Job alone. The script is idempotent: it
-- re-asserts the role's attributes and grants on every run.
--
-- What the role can do: read/write the seven operational tables (the retention job needs DELETE)
-- and use their identity sequence. What it cannot: create or alter objects, bypass RLS, create
-- roles or databases, or truncate.

\set ON_ERROR_STOP on

SELECT format('CREATE ROLE %I LOGIN PASSWORD %L', :'app_role', :'app_password')
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = :'app_role') \gexec

SELECT format(
  'ALTER ROLE %I LOGIN PASSWORD %L NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT',
  :'app_role', :'app_password') \gexec

SELECT format('REVOKE ALL ON DATABASE %I FROM PUBLIC', current_database()) \gexec
SELECT format('GRANT CONNECT ON DATABASE %I TO %I', current_database(), :'app_role') \gexec
SELECT format('GRANT USAGE ON SCHEMA public TO %I', :'app_role') \gexec
SELECT format('REVOKE CREATE ON SCHEMA public FROM %I', :'app_role') \gexec
SELECT format('GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO %I', :'app_role') \gexec
SELECT format('GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO %I', :'app_role') \gexec
-- The blanket grant above covers alembic_version: the app role must not be able to tamper with migration state.
SELECT format('REVOKE ALL ON TABLE alembic_version FROM %I', :'app_role') \gexec

-- Immutable security evidence (migration 0010). Incident lifecycle updates remain permitted;
-- neither the API nor a compromised ordinary UPDATE may rewrite observed events/detections.
SELECT format('REVOKE UPDATE, DELETE ON security_events, security_detections FROM %I', :'app_role')
WHERE to_regclass('security_events') IS NOT NULL AND to_regclass('security_detections') IS NOT NULL \gexec
SELECT format('REVOKE DELETE ON security_incidents FROM %I', :'app_role')
WHERE to_regclass('security_incidents') IS NOT NULL \gexec
-- Migration 0011: the ordinary API can consult replay IDs/receipts, but only the
-- separately provisioned maintenance role may append them or retire evidence.
SELECT format('REVOKE INSERT, UPDATE, DELETE ON security_replay_tombstones, security_retention_receipts FROM %I', :'app_role')
WHERE to_regclass('security_replay_tombstones') IS NOT NULL AND to_regclass('security_retention_receipts') IS NOT NULL \gexec

-- Tables created by later migrations (run by the owner) inherit the same grants.
-- Migration 0013: provider event receipts are append-only, reinforced independently of RLS.
SELECT format('REVOKE UPDATE, DELETE ON billing_event_receipts FROM %I', :'app_role')
WHERE to_regclass('billing_event_receipts') IS NOT NULL \gexec

SELECT format('ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO %I', :'app_role') \gexec
SELECT format('ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT USAGE, SELECT ON SEQUENCES TO %I', :'app_role') \gexec

-- Fail loudly if the result is not what the tenant boundary assumes.
SELECT (rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb) AS privileged
FROM pg_roles WHERE rolname = :'app_role' \gset
\if :privileged
  \echo 'FATAL: the application role is privileged; row-level security would not apply to it'
  SELECT 1 / 0;
\endif
