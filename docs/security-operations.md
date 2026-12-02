# Security operations

## Controls

- API responses set no-store, nosniff, deny framing, no-referrer, a restrictive API CSP,
  and a restrictive browser permissions policy. HSTS is valid only in a non-development
  HTTPS deployment and is controlled by `ART_HSTS_ENABLED`.
- CORS uses `ART_CORS_ALLOWED_ORIGINS`; wildcard origins and path-bearing or malformed
  values are rejected. Credentials are not enabled. Bearer-header authentication avoids
  ambient cookie authentication, so CSRF does not have the same attack path. If a future
  BFF uses cookies, it must add Secure, HttpOnly, SameSite and anti-CSRF controls.
- Rate policies are explicit: `ART_AUTH_REQUESTS_PER_MINUTE`,
  `ART_SIMULATION_CREATES_PER_MINUTE`, `ART_APPROVAL_REQUESTS_PER_MINUTE`, and
  `ART_ADMIN_REQUESTS_PER_MINUTE`, plus a per-authenticated-user budget
  `ART_USER_REQUESTS_PER_MINUTE` (default 120, keyed by organization + subject, independent of the
  network address). Development uses an in-process limiter. Production must inject a distributed
  implementation and edge controls.
- **Client address behind proxies.** The per-address limit keys on the real client: with
  `ART_TRUSTED_PROXY_HOPS=N` the address is the N-th entry from the right of `X-Forwarded-For`
  (each trusted proxy appends the address it saw); entries further left are client-supplied and
  ignored. Fewer entries than hops, or a non-IP entry, falls back to the TCP peer. `0` (the
  development default) ignores the header. This is sound only if the service is reachable solely
  through those proxies (NetworkPolicy / private network): a direct connection could forge the
  whole header.
- **Platform operator role.** `platform_admin` (OIDC `roles` claim or `Bearer development:platform_admin:<subject>#<org>`)
  reads platform-level reports (`GET /api/v1/compliance/report`) and nothing tenant-administrative. It is honoured only
  inside `ART_PLATFORM_ORGANIZATION_ID`; configure the IdP to issue it exclusively to platform operators. Tenant
  `admin` no longer holds `compliance:read`.
- **Container default.** The image's default command is the fail-closed production entrypoint
  (`python -m art_sim.api.serve`); the development composition (forgeable bearer tokens) must be requested explicitly,
  as `docker-compose.yml` does. `tests/security/test_platform_role_and_container_defaults.py` guards this.
- **Logout revokes the token on the server.** `POST /api/v1/logout` records the access token's id (`jti`, or a
  SHA-256 fingerprint when the IdP issues none; never the token) in a revocation store, and every authenticated
  request checks it, so a logged-out or stolen token stops working before `exp`. Production requires a *shared*
  store (the Redis adapter reuses `ART_RATE_LIMIT_ENDPOINT`, key prefix `art-sim:revoked`); an unreachable store
  answers 503 rather than accepting a possibly revoked token. Entries live `max token lifetime + clock skew`.
- **Token lifetime cap.** Tokens whose `exp - iat` exceeds `ART_OIDC_MAX_TOKEN_LIFETIME_SECONDS` (default 3600,
  range 60-86400) are rejected. **Configure the IdP's access-token lifetime at or below this value**, otherwise
  every login fails; Keycloak's default (5 minutes) is well inside it.
- **Expensive analysis.** The Choke Point / exposure analysis runs off the event loop and has its own per-user
  budget `ART_ANALYSIS_REQUESTS_PER_MINUTE` (default 30; the UI requests it once per opened tab).
- **Audit visibility is per tenant.** Every audit event records the caller's `organization_id`
  (none for unauthenticated or system events). `GET /api/v1/security/status` returns only the
  caller's own tenant's events; events without a tenant are shown to no tenant administrator.
- Security counters (returned by `/api/v1/security/status` only to admins of the platform organization, since they are process-global) are aggregate only: authentication success/failure, authorization
  denial, MFA failure, rate-limit excess, and approval denial. They contain no token or
  secret labels.

## Audit and alerting

Typed security events include authentication success/failure, MFA failure, authorization denial,
rate-limit excess, logout, simulation lifecycle, approval request/decisions, lease acquire/
expiry, fencing rejection, retry, poison, recovery, result publication, configuration
failure, and security-admin reads. Fields are restricted to event/time/type, subject, issuer, request ID, optional
run ID, source and result. The schema cannot accept authorization headers, cookies,
tokens, passwords, keys, arbitrary metadata, or raw request bodies. A central redactor
also replaces bearer/JWT material and credential-labelled values in the remaining
free-text fields before serialization.

Alert on bursts of authentication failures, authorization denials, unauthorized approval
attempts, admin reads, unknown JWT key IDs, and rate-limit excess. Production must export
to immutable retention/SIEM and define retention, access review, clock synchronization,
and privacy policy. The in-memory sink is development-only.

## Incident response

For compromised identity or token: revoke sessions/tokens at the IdP, disable the account,
rotate affected keys, inspect correlated request/run IDs, and review approval events. For
issuer/JWKS compromise: stop acceptance, rotate provider keys and configuration, purge
edge caches, and validate all recent sensitive decisions. For suspicious approval:
pause workers, preserve immutable audit and checkpoint evidence, revoke the identity,
and do not resume until HMAC and lifecycle state are verified.

Secrets remain behind provider-neutral ports; production rejects the environment adapter
and requires an async external provider backed by a managed secret service.
Never print or return approval material, IdP client secrets, database credentials, access
tokens, refresh tokens, private keys, or full authorization/cookie headers.

Any credential exposed outside its intended secret boundary must be rotated through its
own provider. In particular, rotate an exposed Neo4j password; this repository does not
perform that external operation and does not modify `.env` automatically.

Retention is configured explicitly; see [data retention](data-retention.md). No legal or
compliance duration is inferred by the application.
