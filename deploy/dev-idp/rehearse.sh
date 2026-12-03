#!/usr/bin/env bash
# Go-live rehearsal: production stack + real OIDC issuer (Keycloak) -> /readiness "ready", then
# real tokens end to end (no token = 401, operator token = 200, tenant isolation). Everything is
# throw-away (own compose project, own secrets dir, volumes removed). KEEP=1 leaves it running.
# ART_REHEARSAL_EXTERNAL_DSN_FILE=<file holding the app-role DSN> rehearses against a managed
# PostgreSQL already migrated and provisioned (e.g. Supabase, deploy/supabase/README.md) instead.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."
DIR=deploy/dev-idp/.rehearsal
API_PORT="${ART_HTTP_PORT:-8080}"
IDP_PORT="${ART_REHEARSAL_IDP_PORT:-8444}"
export ART_HTTP_PORT="$API_PORT" ART_REHEARSAL_IDP_PORT="$IDP_PORT"
COMPOSE=(docker compose -p art-rehearsal -f docker-compose.prod.yml -f deploy/dev-idp/docker-compose.rehearsal.yml)

mkdir -p "$DIR/certs" "$DIR/secrets"
MSYS2_ARG_CONV_EXCL="*" openssl req -x509 -newkey rsa:2048 -nodes -days 2 -keyout "$DIR/certs/key.pem" -out "$DIR/certs/cert.pem" \
  -subj "/CN=keycloak" -addext "subjectAltName=DNS:keycloak,DNS:localhost,IP:127.0.0.1" 2>/dev/null
chmod 644 "$DIR/certs/key.pem"   # read by the keycloak user; the key is disposable
export ART_APP_DB_PASSWORD="$(openssl rand -hex 24)"
openssl rand -hex 32 > "$DIR/secrets/ART_SIM_APPROVAL_SECRET"
printf 'postgresql://artsim:artsim@postgres:5432/artsim' > "$DIR/secrets/ART_DATABASE_MIGRATION_DSN"
printf 'postgresql://artsim_app:%s@postgres:5432/artsim' "$ART_APP_DB_PASSWORD" > "$DIR/secrets/ART_DATABASE_DSN"
SERVICES=(api worker keycloak)
if [ -n "${ART_REHEARSAL_EXTERNAL_DSN_FILE:-}" ]; then
  cp "$ART_REHEARSAL_EXTERNAL_DSN_FILE" "$DIR/secrets/ART_DATABASE_DSN"
  rm -f "$DIR/secrets/ART_DATABASE_MIGRATION_DSN"   # the managed database is migrated by its owner
  COMPOSE+=(-f deploy/supabase/docker-compose.supabase.yml)
  SERVICES=(--no-deps api worker keycloak redis otel-collector)
fi
printf 'redis://redis:6379/1' > "$DIR/secrets/ART_BROKER_CREDENTIAL"

cleanup() {
  if [ "${KEEP:-0}" != "1" ]; then "${COMPOSE[@]}" down -v --remove-orphans >/dev/null 2>&1 || true; rm -rf "$DIR"; fi
}
trap cleanup EXIT

"${COMPOSE[@]}" up -d --build "${SERVICES[@]}"

ready=""
for _ in $(seq 1 100); do
  ready="$(curl -s --max-time 3 "http://127.0.0.1:$API_PORT/readiness" || true)"
  echo "$ready" | grep -q '"identity_provider":"ok"' && echo "$ready" | grep -qv '"unavailable"' && break
  sleep 3
done
echo "readiness: $ready"
echo "$ready" | grep -q '"identity_provider":"ok"' || { echo "FAIL: not ready" >&2; "${COMPOSE[@]}" logs --tail 40 api worker keycloak >&2; exit 1; }
echo "$ready" | grep -q '"unavailable"' && { echo "FAIL: a dependency is unavailable" >&2; exit 1; }

token() {  # $1 client (tenant), $2 user, $3 password
  curl -s --cacert "$DIR/certs/cert.pem" "https://localhost:$IDP_PORT/realms/art/protocol/openid-connect/token" \
    -d grant_type=password -d "client_id=art-sim-$1" -d "username=$2" -d "password=$3" | python -c 'import json,sys; print(json.load(sys.stdin)["access_token"])'
}
status() { curl -s -o /dev/null -w '%{http_code}' "$@"; }
API="http://127.0.0.1:$API_PORT/api/v1"
ACME="$(token acme alice dev-only-alice-pw)"
GLOBEX="$(token globex alice dev-only-alice-pw)"

fail=0
check() { if [ "$2" = "$3" ]; then echo "ok    $1"; else echo "FAIL  $1 (got $2, want $3)"; fail=1; fi; }
check "no token is rejected"              "$(status "$API/simulations")" 401
check "forged token is rejected"          "$(status -H "Authorization: Bearer ${ACME%?}x" "$API/simulations")" 401
check "acme operator lists its runs"      "$(status -H "Authorization: Bearer $ACME" "$API/simulations")" 200
check "acme reads its inventory"          "$(status -H "Authorization: Bearer $ACME" "$API/inventory")" 200
check "globex operator lists its runs"    "$(status -H "Authorization: Bearer $GLOBEX" "$API/simulations")" 200
VIEWER="$(token acme vera dev-only-vera-pw)"
ASSET_ID="$(python -c 'import uuid; print(uuid.uuid4())')"
ASSET='{"assets":[{"asset_id":"'"$ASSET_ID"'","name":"rehearsal-web","asset_type":"compute","environment":"production","provider":"aws"}]}'
assets() { curl -s -H "Authorization: Bearer $1" "$API/inventory" | python -c 'import json,sys; print(json.load(sys.stdin)["assets"])'; }
ACME_BEFORE="$(assets "$ACME")"; GLOBEX_BEFORE="$(assets "$GLOBEX")"
check "acme viewer cannot import"         "$(status -X POST -H "Authorization: Bearer $VIEWER" -H 'Content-Type: application/json' -d "$ASSET" "$API/inventory/import")" 403
check "acme operator imports an asset"    "$(status -X POST -H "Authorization: Bearer $ACME" -H 'Content-Type: application/json' -d "$ASSET" "$API/inventory/import")" 201
check "acme sees its asset"               "$(assets "$ACME")" "$((ACME_BEFORE + 1))"
check "globex cannot see acme's asset"    "$(assets "$GLOBEX")" "$GLOBEX_BEFORE"
check "globex cannot delete acme's asset" "$(status -X DELETE -H "Authorization: Bearer $GLOBEX" "$API/inventory/assets/$ASSET_ID")" 404
check "acme removes the rehearsal asset"  "$(status -X DELETE -H "Authorization: Bearer $ACME" "$API/inventory/assets/$ASSET_ID")" 204
[ "$fail" = 0 ] && echo "PASS: production stack is ready against a real OIDC issuer" || exit 1
