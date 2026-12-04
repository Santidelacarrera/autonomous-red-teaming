-- Dedicated offline security-evidence maintenance identity, provisioned by the owner.
-- Apply migrations first. Never inject this identity into API/worker/collector pods.
-- psql -v ON_ERROR_STOP=1 -d artsim -v maintenance_role=artsim_security_maintenance \
--      -v maintenance_password="$ART_SECURITY_MAINTENANCE_PASSWORD" \
--      -f deploy/postgres/security-maintenance-role.sql
-- The operator injects its DSN only as ART_SECURITY_MAINTENANCE_DSN for the CLI process.

\set ON_ERROR_STOP on
BEGIN;

SELECT format('CREATE ROLE %I LOGIN PASSWORD %L', :'maintenance_role', :'maintenance_password')
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = :'maintenance_role') \gexec
SELECT format(
  'ALTER ROLE %I LOGIN PASSWORD %L NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT',
  :'maintenance_role', :'maintenance_password') \gexec

-- Refuse repurposing an owner or a role that could SET ROLE into an inherited identity.
SELECT (
  EXISTS (SELECT 1 FROM pg_class WHERE relowner = (SELECT oid FROM pg_roles WHERE rolname = :'maintenance_role'))
  OR EXISTS (SELECT 1 FROM pg_namespace WHERE nspowner = (SELECT oid FROM pg_roles WHERE rolname = :'maintenance_role'))
  OR EXISTS (SELECT 1 FROM pg_database WHERE datdba = (SELECT oid FROM pg_roles WHERE rolname = :'maintenance_role'))
  OR EXISTS (SELECT 1 FROM pg_auth_members WHERE member = (SELECT oid FROM pg_roles WHERE rolname = :'maintenance_role'))
) AS unsafe_identity \gset
\if :unsafe_identity
  \echo 'FATAL: maintenance identity must own no objects and have no role memberships'
  SELECT 1 / 0;
\endif

SELECT format('REVOKE ALL ON DATABASE %I FROM %I', current_database(), :'maintenance_role') \gexec
SELECT format('GRANT CONNECT ON DATABASE %I TO %I', current_database(), :'maintenance_role') \gexec
SELECT format('REVOKE ALL ON SCHEMA public FROM %I', :'maintenance_role') \gexec
SELECT format('GRANT USAGE ON SCHEMA public TO %I', :'maintenance_role') \gexec
SELECT format('REVOKE ALL ON ALL TABLES IN SCHEMA public FROM %I', :'maintenance_role') \gexec
SELECT format('REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM %I', :'maintenance_role') \gexec

SELECT format('GRANT SELECT, INSERT, DELETE ON security_events, security_detections, security_incidents TO %I', :'maintenance_role') \gexec
SELECT format('GRANT SELECT, INSERT ON security_replay_tombstones, security_retention_receipts TO %I', :'maintenance_role') \gexec
SELECT format('GRANT SELECT ON inventory_assets TO %I', :'maintenance_role') \gexec

-- PUBLIC grants cannot be negated by a REVOKE from one role. Refuse unsafe effective
-- permissions instead of modifying unrelated roles or silently leaving a bypass.
SELECT (
  has_schema_privilege(:'maintenance_role', 'public', 'CREATE')
  OR EXISTS (SELECT 1 FROM (VALUES ('security_events'), ('security_detections'),
      ('security_incidents'), ('security_replay_tombstones'), ('security_retention_receipts')) AS t(name)
    WHERE has_table_privilege(:'maintenance_role', 'public.' || t.name, 'UPDATE')
       OR has_table_privilege(:'maintenance_role', 'public.' || t.name, 'TRUNCATE'))
  OR has_table_privilege(:'maintenance_role', 'public.security_replay_tombstones', 'DELETE')
  OR has_table_privilege(:'maintenance_role', 'public.security_retention_receipts', 'DELETE')
) AS unsafe_effective_grants \gset
\if :unsafe_effective_grants
  \echo 'FATAL: effective public or inherited grants exceed the maintenance permission contract'
  SELECT 1 / 0;
\endif

-- No UPDATE, TRUNCATE, owner rights, schema CREATE, broad default grants or sequence grants.
-- Tombstones and receipts remain append-only; the CLI cannot erase its own operation history.
COMMIT;
