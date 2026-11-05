#!/usr/bin/env bash
# Start the throw-away Keycloak IdP used by tests/integration/test_oidc_keycloak.py.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
mkdir -p certs
if [ ! -s certs/cert.pem ]; then
  openssl req -x509 -newkey rsa:2048 -nodes -days 30 -keyout certs/key.pem -out certs/cert.pem \
    -subj "/CN=localhost" -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" 2>/dev/null
  chmod 644 certs/key.pem   # read by the keycloak user inside the container; the key is disposable
fi
docker compose up -d
for _ in $(seq 1 90); do
  if curl -sk --max-time 3 https://localhost:8443/realms/art/.well-known/openid-configuration | grep -q '"issuer"'; then
    echo "keycloak ready: issuer https://localhost:8443/realms/art  CA bundle: $(pwd)/certs/cert.pem"
    exit 0
  fi
  sleep 3
done
echo "keycloak did not become ready" >&2; docker compose logs --tail 30 >&2; exit 1
