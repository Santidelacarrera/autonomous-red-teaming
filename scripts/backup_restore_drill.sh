#!/usr/bin/env bash
# Controlled backup -> failure -> restore -> verify disaster-recovery drill.
#
# Implements the "Controlled backup -> failure -> restore -> resume" procedure documented
# in docs/disaster-recovery.md against a real, disposable PostgreSQL — not a description of
# a procedure, an executable one. It:
#
#   1. starts a disposable "source" PostgreSQL container and applies migrations to it
#      (scripts/run_migrations.py, so the drill exercises the real production schema path);
#   2. seeds a handful of representative rows across every coordination table;
#   3. takes a `pg_dump` custom-format backup and records its SHA-256;
#   4. injects a controlled failure by killing the source container (step 4 of the
#      documented procedure — "inject a controlled database/process failure");
#   5. starts a separate, isolated "recovery" PostgreSQL container with its own network
#      alias (step 5 — "separate identities/networking") and `pg_restore`s into it;
#   6. verifies table-by-table row counts and a content checksum match between what was
#      backed up and what was restored, and that `alembic_version` is at the expected head;
#   7. tears everything down and prints a pass/fail report.
#
# Requires only Docker: every PostgreSQL client (psql/pg_dump/pg_restore/pg_isready) is run
# *inside* the matching server container, so the client and server majors always agree. (A host
# client of a newer major emits `SET transaction_timeout`, which a PG16 server rejects, and the
# weekly hosted run failed for exactly that class of reason once ubuntu-latest moved on.) Exits
# non-zero on any verification failure. Safe to run repeatedly; it never touches a real
# deployment's database — only containers it creates and removes itself.
set -euo pipefail
umask 077

DRILL_ID="$(openssl rand -hex 8)"
SOURCE_CONTAINER="art-sim-dr-drill-source-${DRILL_ID}"
RECOVERY_CONTAINER="art-sim-dr-drill-recovery-${DRILL_ID}"
NETWORK="art-sim-dr-drill-net-${DRILL_ID}"
# Cleanup is restricted to immutable IDs returned by successful creates in this run.
# A failed create must never authorize deletion of an existing resource with that name.
SOURCE_CONTAINER_ID=""
RECOVERY_CONTAINER_ID=""
NETWORK_ID=""
PG_IMAGE="postgres:16-alpine@sha256:f2f98726820d0342055351c6e9d36e705f5bfffb3dd53ff556325114b08afb6d"
# Generated fresh for this disposable container on every run (never a literal secret
# checked into the script) -- it never outlives the drill and is used nowhere else.
PG_PASSWORD="$(openssl rand -hex 16)"
DB_NAME="artsim"
WORKDIR="$(mktemp -d)"
BACKUP_FILE="${WORKDIR}/backup.dump"

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

# Run a PostgreSQL client tool inside the given container (version-matched to its server).
pgx() {
  local container="$1"; shift
  if [ "$1" = "psql" ]; then
    shift
    # SQL failures (including fixture/verification failures) must stop the drill.
    docker exec -i -e PGPASSWORD="${PG_PASSWORD}" "${container}" psql -X -v ON_ERROR_STOP=1 "$@"
  else
    docker exec -i -e PGPASSWORD="${PG_PASSWORD}" "${container}" "$@"
  fi
}

log() { printf '[dr-drill] %s\n' "$1"; }
fail() { printf '[dr-drill] FAIL: %s\n' "$1" >&2; exit 1; }

cleanup() {
  log "tearing down drill containers"
  if [ -n "${SOURCE_CONTAINER_ID}" ]; then
    docker rm -f "${SOURCE_CONTAINER_ID}" >/dev/null 2>&1 || true
  fi
  if [ -n "${RECOVERY_CONTAINER_ID}" ]; then
    docker rm -f "${RECOVERY_CONTAINER_ID}" >/dev/null 2>&1 || true
  fi
  if [ -n "${NETWORK_ID}" ]; then
    docker network rm "${NETWORK_ID}" >/dev/null 2>&1 || true
  fi
  rm -rf "${WORKDIR}"
}
trap cleanup EXIT

# Fingerprint every public table, including later evidence/retention migrations, rather
# than a stale list of coordination tables. Catalog names are SQL-quoted by PostgreSQL.
# Same server major and TZ in both containers keep the text representation comparable.
content_checksums() {
  pgx "$1" psql -v ON_ERROR_STOP=1 -U postgres -d "${DB_NAME}" -At <<'SQL'
SELECT format(
  'SELECT %L || count(*)::text || '':'' || coalesce(md5(string_agg(x::text, '''' ORDER BY x::text)), ''-'') FROM %I.%I x',
  tablename || ':', schemaname, tablename)
FROM pg_tables WHERE schemaname = 'public' ORDER BY tablename
\gexec
SQL
}

assert_rls() {
  local failures
  failures="$(pgx "$1" psql -v ON_ERROR_STOP=1 -U postgres -d "${DB_NAME}" -At <<'SQL'
SELECT c.relname FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p') AND c.relname <> 'alembic_version'
AND (NOT c.relrowsecurity OR NOT c.relforcerowsecurity
     OR NOT EXISTS (SELECT 1 FROM pg_policy p WHERE p.polrelid = c.oid))
ORDER BY c.relname;
SQL
)"
  [ -z "${failures}" ] || fail "application tables lack forced row-level security/policies: ${failures}"
}

rls_snapshot() {
  pgx "$1" psql -v ON_ERROR_STOP=1 -U postgres -d "${DB_NAME}" -At <<'SQL'
SELECT json_build_array(schemaname, tablename, policyname, permissive, roles, cmd, qual, with_check)::text
FROM pg_policies WHERE schemaname = 'public' ORDER BY tablename, policyname;
SQL
}

wait_for_postgres() {
  # The official postgres image starts a *temporary* server while initializing a fresh data
  # directory (reachable only over its unix socket), stops it, then starts the real one.
  # `docker exec pg_isready` succeeds during that first phase, so it races the restart and a
  # client connecting right after sees "server closed the connection unexpectedly". Require the
  # ready banner twice (temporary + final server) AND a successful TCP probe (inside the container).
  local container="$1" banners
  for _ in $(seq 1 90); do
    banners="$(docker logs "${container}" 2>&1 | grep -c 'database system is ready to accept connections' || true)"
    if [ "${banners}" -ge 2 ] && pgx "${container}" pg_isready -h 127.0.0.1 -U postgres >/dev/null 2>&1; then
      return 0
    fi
    sleep 1
  done
  fail "${container} did not become ready in time"
}

log "step 1/9: starting disposable source PostgreSQL"
NETWORK_ID="$(docker network create "${NETWORK}")"
SOURCE_CONTAINER_ID="$(docker run -d --name "${SOURCE_CONTAINER}" --network "${NETWORK}" \
  -e POSTGRES_PASSWORD="${PG_PASSWORD}" -e POSTGRES_DB="${DB_NAME}" \
  -p "127.0.0.1::5432" "${PG_IMAGE}")"
wait_for_postgres "${SOURCE_CONTAINER}"
SOURCE_BINDING="$(docker port "${SOURCE_CONTAINER_ID}" 5432/tcp)"
SOURCE_PORT="${SOURCE_BINDING##*:}"
[[ "${SOURCE_BINDING}" = 127.0.0.1:* && "${SOURCE_PORT}" =~ ^[0-9]+$ ]] \
  || fail "source database did not receive a loopback-only port"

SOURCE_DSN="postgresql://postgres:${PG_PASSWORD}@127.0.0.1:${SOURCE_PORT}/${DB_NAME}"

log "step 2/9: applying migrations to the source (the real production schema path)"
ART_MIGRATION_DATABASE_DSN="${SOURCE_DSN}" ART_DATABASE_DSN="${SOURCE_DSN}" python "${REPO_ROOT}/scripts/run_migrations.py" upgrade head

log "step 3/9: seeding representative rows across every coordination table"
RUN_ID="$(python -c 'import uuid; print(uuid.uuid4())')"
pgx "${SOURCE_CONTAINER}" psql -U postgres -d "${DB_NAME}" -v run_id="'${RUN_ID}'" -q <<'SQL'
INSERT INTO simulation_runs (run_id, payload, status, approval_status, updated_at)
VALUES (:run_id, '{"scenario_id": "dr-drill"}', 'completed', 'not_required', now());
INSERT INTO workflow_checkpoints (run_id, payload, checksum, checkpoint_version, created_at)
VALUES (:run_id, '{}', 'deadbeef', 1, now());
INSERT INTO simulation_results (run_id, workflow_version, payload, created_at)
VALUES (:run_id, 'v1', '{"findings": []}', now());
INSERT INTO audit_events (event_id, run_id, payload)
VALUES (gen_random_uuid(), :run_id, '{"event_type": "simulation.completed"}');
INSERT INTO usage_events (organization_id, event_id, metric, quantity, occurred_at) VALUES ('dr-org', 'drill-1', 'simulation_run', 1, now());
INSERT INTO mesh_incidents (organization_id, incident_id, state, body) VALUES ('dr-org', gen_random_uuid(), 'VERIFIED', '{}');
INSERT INTO mesh_audit (organization_id, seq, hash, body) VALUES ('dr-org', 0, 'h0', '{}');
INSERT INTO inventory_assets (organization_id, asset_id, payload) VALUES ('dr-org', :run_id, '{}');
INSERT INTO inventory_findings (organization_id, finding_id, asset_id, payload)
VALUES ('dr-org', gen_random_uuid(), :run_id, '{}');
INSERT INTO control_plane_records (organization_id,kind,entity_id,version,body)
VALUES ('dr-org','organization',:run_id,1,
  '{"organization_id":"dr-org","display_name":"Recovery fixture","enabled":true,"enforce_membership":false,"version":1}');
INSERT INTO billing_accounts (organization_id,livemode,customer_id,subscription_id,body)
VALUES ('dr-org',false,'cus_drill','sub_drill',
  '{"binding":{"customer_id":"cus_drill","subscription_id":"sub_drill","price_id":"price_drill","plan_id":"fixture","period_anchor":"2026-12-01T00:00:00Z","interval":"monthly"},"livemode":false,"version":1,"status":"suspended","reason":"binding-awaits-verification","hold":false}');
INSERT INTO billing_event_receipts (organization_id,event_id,content_sha256,event_type,received_at)
VALUES ('dr-org','evt_drill',repeat('a',64),'invoice.paid',now());
INSERT INTO automation_jobs (organization_id,job_id,kind,due,enabled,version,body)
VALUES ('dr-org',:run_id,'schedule',now(),true,1,
  jsonb_build_object('job_id',:run_id,'kind','schedule','scenario_id','shadow-demo',
    'interval_minutes',60,'next_due',now(),'enabled',true,'version',1));
SQL

log "step 4/9: recording pre-failure evidence (row counts + backup checksum)"
assert_rls "${SOURCE_CONTAINER}"
PRE_RLS="$(rls_snapshot "${SOURCE_CONTAINER}")"
[ -n "${PRE_RLS}" ] || fail "source database has no tenant policy definitions"
PRE_COUNTS="$(pgx "${SOURCE_CONTAINER}" psql -U postgres -d "${DB_NAME}" -At -c \
  "SELECT count(*) FROM simulation_runs UNION ALL SELECT count(*) FROM workflow_checkpoints UNION ALL SELECT count(*) FROM simulation_results UNION ALL SELECT count(*) FROM audit_events UNION ALL SELECT count(*) FROM inventory_assets UNION ALL SELECT count(*) FROM inventory_findings UNION ALL SELECT count(*) FROM usage_events UNION ALL SELECT count(*) FROM mesh_incidents UNION ALL SELECT count(*) FROM mesh_audit" \
  | tr '\n' ',')"
pgx "${SOURCE_CONTAINER}" pg_dump -U postgres -Fc "${DB_NAME}" > "${BACKUP_FILE}"
PRE_CHECKSUMS="$(content_checksums "${SOURCE_CONTAINER}")"
BACKUP_SHA="$(sha256sum "${BACKUP_FILE}" | cut -d' ' -f1)"
log "backup sha256: ${BACKUP_SHA}"

log "step 5/9: injecting a controlled failure (killing the source container)"
docker kill "${SOURCE_CONTAINER}" >/dev/null

log "step 6/9: starting an isolated recovery PostgreSQL (separate identity/network)"
RECOVERY_CONTAINER_ID="$(docker run -d --name "${RECOVERY_CONTAINER}" --network "${NETWORK}" \
  -e POSTGRES_PASSWORD="${PG_PASSWORD}" -e POSTGRES_DB="${DB_NAME}" \
  "${PG_IMAGE}")"
wait_for_postgres "${RECOVERY_CONTAINER}"

log "step 7/9: restoring the backup into the isolated recovery instance"
pgx "${RECOVERY_CONTAINER}" pg_restore -U postgres -d "${DB_NAME}" --no-owner --exit-on-error < "${BACKUP_FILE}"

log "step 8/9: verifying migration state, row counts and the content checksum"
RECOVERED_VERSION="$(pgx "${RECOVERY_CONTAINER}" psql -U postgres -d "${DB_NAME}" -At -c "SELECT version_num FROM alembic_version")"
[ -n "${RECOVERED_VERSION}" ] || fail "recovered database has no alembic_version row"
EXPECTED_HEAD="$(cd "${REPO_ROOT}" && python -m alembic -c alembic.ini heads | awk 'NR==1 {print $1}')"
[ -n "${EXPECTED_HEAD}" ] || fail "could not determine the expected migration head"
[ "${RECOVERED_VERSION}" = "${EXPECTED_HEAD}" ]   || fail "recovered schema is at ${RECOVERED_VERSION}, expected head ${EXPECTED_HEAD}"
log "recovered schema is at the expected head ${RECOVERED_VERSION}"

# Every application table must retain forced RLS, and policy definitions (not merely
# their count) must match the migrated source, including future evidence tables.
assert_rls "${RECOVERY_CONTAINER}"
POST_RLS="$(rls_snapshot "${RECOVERY_CONTAINER}")"
[ "${PRE_RLS}" = "${POST_RLS}" ] || fail "tenant policy definitions changed after restore"
log "forced row-level security and complete policy definitions survived the restore"

POST_COUNTS="$(pgx "${RECOVERY_CONTAINER}" psql -U postgres -d "${DB_NAME}" -At -c \
  "SELECT count(*) FROM simulation_runs UNION ALL SELECT count(*) FROM workflow_checkpoints UNION ALL SELECT count(*) FROM simulation_results UNION ALL SELECT count(*) FROM audit_events UNION ALL SELECT count(*) FROM inventory_assets UNION ALL SELECT count(*) FROM inventory_findings UNION ALL SELECT count(*) FROM usage_events UNION ALL SELECT count(*) FROM mesh_incidents UNION ALL SELECT count(*) FROM mesh_audit" \
  | tr '\n' ',')"
[ "${PRE_COUNTS}" = "${POST_COUNTS}" ] || fail "row counts diverged after restore (pre=${PRE_COUNTS} post=${POST_COUNTS})"

POST_CHECKSUMS="$(content_checksums "${RECOVERY_CONTAINER}")"
[ "${PRE_CHECKSUMS}" = "${POST_CHECKSUMS}" ]   || fail "table content diverged after restore (pre: $(echo "${PRE_CHECKSUMS}" | tr '
' ' ') post: $(echo "${POST_CHECKSUMS}" | tr '
' ' '))"
log "per-table content checksums match"

RECOVERED_RUN_STATUS="$(pgx "${RECOVERY_CONTAINER}" psql -U postgres -d "${DB_NAME}" -At -c \
  "SELECT status FROM simulation_runs WHERE run_id = '${RUN_ID}'")"
[ "${RECOVERED_RUN_STATUS}" = "completed" ] || fail "seeded run's terminal status did not survive restore"

log "step 9/9: drill passed — backup sha256=${BACKUP_SHA}, row counts and content checksums match, schema at head ${RECOVERED_VERSION}"
echo "DR_DRILL_RESULT=PASS"
