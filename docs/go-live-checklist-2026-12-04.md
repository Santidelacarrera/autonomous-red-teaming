# Archivo historico: checklist anterior al 2026-12-05

Este documento conserva evidencia de versiones anteriores. La guia vigente es [go-live-checklist.md](go-live-checklist.md). No usar los numeros de migracion, resultados o afirmaciones de completitud de este archivo como criterios actuales.

# Go-live checklist

**Current scope (2026-12-04):** [MVP pilot acceptance](mvp-pilot-acceptance.md) adds real-browser
and isolated production-composition checks. The older assessment below is historical. The requested
enterprise product still has implementation gaps, recorded in [PROJECT_STATUS.md](../PROJECT_STATUS.md),
as well as deployment prerequisites. For security operations, migrate through **0011**,
reapply `deploy/postgres/app-role.sql`, configure the trusted collector identity and
MFA contract, verify detection readiness, and agree an evidence capacity/retention plan.
See [operations and limits](detection-and-playbooks.md) and [this cycle's validation](enterprise-cycle-2026-12-03.md).

Everything in this repository that can be built, tested and verified without the operator's
infrastructure has been. The platform is `SIMULATION-ONLY` and its production status stays
`NOT READY — pending external infrastructure only` until the items below are done *by the
operator*. This list is the single place that says what is left; each item names the evidence that
closes it. Nothing here is a code defect.

## Must do before the first production request

| # | Item | Why it cannot be done here | Evidence that closes it |
|---|---|---|---|
| 1 | **Production OIDC tenant** issuing a trustworthy `org_id` claim (and MFA `amr` if sensitive actions require it). The adapter itself is already verified against a real Keycloak (`deploy/dev-idp/`, `tests/integration/test_oidc_keycloak.py`); only the operator's tenant configuration remains | needs the operator's identity provider | `/readiness` reports `identity_provider: ok`; copy the Keycloak realm's mappers (audience, `roles`, `org_id`) from `deploy/dev-idp/realm-art.json` into the tenant. `tests/integration/test_oidc_keycloak.py` is pinned to the dev realm (hard-coded issuer `https://localhost:8443/realms/art` and dev users), so it cannot be re-pointed at the operator tenant: it proves the adapter, not the tenant. Prove the tenant with real tokens instead: set `ART_OIDC_ISSUER`/`ART_OIDC_JWKS_URL`/audience for the production stack, fetch a token for an operator user and a user of a second organization, and confirm no/forged token `401`, a viewer is `403` on an import, an operator is `201`, and the second organization sees none of the first one's assets. Use the isolated `scripts/rehearse_mvp_pilot.py` journey first; it never accepts a customer DSN or custom issuer. For an existing deployment use `scripts/check_pilot_deployment.py --live` for bounded GET-only observations, then prove tenant/MFA behavior through the operator acceptance procedure |
| 2 | **Managed PostgreSQL** with TLS; run `scripts/run_migrations.py upgrade head` as the owner (`ART_MIGRATION_DATABASE_DSN`), then `deploy/postgres/app-role.sql`; point `ART_DATABASE_DSN` at the unprivileged role | needs the operator's database | `/readiness` `database: ok`, plus a read-only check connected **as the app role** (`psql` with `ART_DATABASE_DSN`, never the owner): `SELECT rolsuper OR rolbypassrls FROM pg_roles WHERE rolname = current_user` is `f`; an unscoped `SELECT count(*) FROM simulation_runs` returns `0` (no `app.scope`/`app.organization_id` declared, so RLS hides every row); inside `BEGIN; ...; ROLLBACK;` an `INSERT` into `simulation_runs` is refused. Do **not** run `python -m art_sim.bas` against the managed database: BAS refuses any non-loopback DSN (`require_loopback_dsn`), and tunnelling it to loopback would write lab runs into production tables. To exercise the full RLS suite, run `tests/integration/test_row_level_security.py` with `ART_PG_TEST_DSN` pointing at a **disposable** loopback PostgreSQL (e.g. restored from a backup of the managed one) |
| 3 | **Redis** (broker + rate limiter) with persistence/TLS decisions | topology is the operator's call | `/readiness` `broker`, `rate_limiter: ok` |
| 4 | **Secret manager** (mounted, AWS Secrets Manager or Vault) holding the approval HMAC key and both DSNs | needs the operator's account | `/readiness` `secret_provider: ok`; rotate the approval secret and confirm old signatures fail |
| 5 | **TLS edge / WAF** (Helm `ingress` or `deploy/edge/`), `ART_TLS_TERMINATED_UPSTREAM`, `ART_TRUSTED_PROXY_HOPS`, CORS origin | needs DNS and certificates | `curl -I` shows HSTS + the security headers; plain HTTP redirects |
| 6 | **SIEM / log shipper** reading the hash-chained audit file (or the direct forward sink); anchor the chain head outside the writer | needs the operator's SIEM | `scripts/verify_audit_log.py` against the shipped copy; reconciliation report clean |
| 7 | **Monitoring backend** behind the OTLP Collector with alerts on readiness, 5xx, auth failures and rate-limit denials | needs the operator's backend | an induced failure pages someone |
| 8 | **Size the policy knobs**: `ART_APPROVAL_TTL_SECONDS`, the `ART_*_RETENTION_DAYS` windows, then enable the Helm retention CronJob (dry-run first) | organisational policy | signed-off values; one dry-run report reviewed |

## Must observe once on hosted infrastructure

| # | Item | Evidence |
|---|---|---|
| 9 | `ci`, `codeql`, `scorecard` and `disaster-recovery-drill` green on `main` after the 2026-11-05 changes | Actions run URLs recorded in the CHANGELOG release entry |
| 10 | Container build + Grype `high` gate + provenance attestation + `verify-container-provenance` on the pushed digest | the `container`, `attest-container`, `verify-container-provenance` jobs succeed |
| 11 | `helm lint` + `helm template` render of the chart | **Done locally 2026-11-10** (helm v3.16.3: lint clean, 8 resources rendered, migration Job reads the owner DSN secret). Still observe it once in the hosted CI. |

## Verified against real services on 2026-11-10 (nothing mocked)

Run on a workstation with Docker; this is what "verified here" means in the rest of this file.

| Area | Evidence |
|---|---|
| Whole test suite against **real PostgreSQL 16 + Redis 7** | 891 passed, 9 skipped (the skips are meta-skips for installed libraries and the Keycloak cases that ran separately) |
| OIDC adapter against a **real Keycloak 26** over TLS, with the new 1-hour token-lifetime cap | `tests/integration/test_oidc_keycloak.py`: 7 passed |
| Production composition (`docker-compose.prod.yml`: PostgreSQL, Redis, OTLP collector, migrate -> db-roles -> api) | `/health` ok; `/readiness`: database, broker, secret_provider, rate_limiter, audit, **token_revocation**, telemetry all `ok`; only `identity_provider` is `unavailable` because the placeholder issuer does not exist |
| **Go-live rehearsal** (2026-11-29): the same production stack wired to a real OIDC issuer (`deploy/dev-idp/rehearse.sh`) | `/readiness` **status ok, all 10 checks `ok`**; real tokens: no/forged token 401, viewer import 403, operator import 201, tenant `globex` sees 0 of `acme`'s assets (RLS through the unprivileged role) |
| **Managed PostgreSQL on Supabase** (2026-11-29, project `qukwetgervdcuguzqejm`, free plan): schema 0007, forced RLS 13/13, Data API roles without grants, unprivileged `artsim_app`, TLS verify-full (`deploy/supabase/`) | production API via the session pooler: `/readiness` all 10 `ok`, the same real-token authn/authz and tenant-isolation checks pass; Supabase security advisor: one intended INFO |
| Disaster-recovery drill | `DR_DRILL_RESULT=PASS`, schema at 0003, row-level security survived the restore (7/7 tables) |
| Helm chart | `helm lint` clean; the chart now sets **every** variable the production composition requires (it was missing 10, so the pod would have crash-looped; `tests/unit/test_helm_required_env.py` keeps it complete) |
| Dependencies | `pip-audit` on `requirements-runtime.lock` and `requirements.lock`: no known vulnerabilities |
| Image | the default command is the fail-closed production entrypoint (exits 1 without configuration) |

Not verifiable without the operator's accounts: items 1-8 above (production IdP tenant, managed database, secret
manager, DNS/TLS/WAF, SIEM, monitoring backend, signed-off retention values), a real payment provider, and signed
build provenance (needs a public repository or Advanced Security; see `docs/supply-chain.md`).

## Added 2026-11-10: inventory and threat intelligence

| # | Item | Why it needs the operator | Evidence |
|---|---|---|---|
| 16 | **Feed the inventory**: export assets, relationships and findings from your own scanners/CMDB into the import format ([docs/inventory.md](inventory.md)) | only the operator has the scanner data; the platform never connects to infrastructure | `GET /api/v1/inventory` shows your counts; the Priorities page ranks real findings |
| 17 | **Schedule the feed job** (compose `intel-fetch`, or Helm `intel.enabled` with a ReadWriteMany claim) and allow egress HTTPS to `www.cisa.gov` and `epss.empiricalsecurity.com` | network egress and storage class are the operator's | `GET /api/v1/inventory` -> `intel.kev/epss.age_days` stays at 0-1 |
| 18 | Grant `ART_DATABASE_DSN`'s unprivileged role to the new tables (already covered by `deploy/postgres/app-role.sql` when run after migrations) | role provisioning is the operator's | `/readiness` -> `inventory: ok` |

## Added 2026-11-26: mesh defense and ATT&CK

| # | Item | Why it needs the operator | Evidence |
|---|---|---|---|
| 19 | **Apply migrations `0006` and `0007`** and re-run `deploy/postgres/app-role.sql` (grants cover the new tables; RLS makes `mesh_audit` append-only for the app role) | owner credentials | `/readiness` -> `mesh: ok`; the application role cannot UPDATE/DELETE `mesh_audit` |
| 20 | **Decide whether to run mesh at all.** Without a connector the API only serves persisted incidents. To act on a system, ship a connector and policy ([runbook](mesh-runbooks.md) section 6) and pilot it on a non-production asset first | only the operator can grant access to its systems | a reviewed cycle report from the pilot |
| 21 | **Schedule observation checks** (`POST /api/v1/mesh/incidents/{id}/monitor`) if a connector is enabled; no scheduler ships | needs an operator token and a scheduler | verified incidents close after their window |
| 22 | Allow egress HTTPS to `raw.githubusercontent.com` for the monthly ATT&CK fetch (`intel.attack.enabled`, or the compose `intel-fetch` service) | network policy is the operator's | `GET /api/v1/attack/catalog` -> `available: true`, version and SHA-256 |
| 23 | **Anchor the mesh audit head** outside the database (SIEM/object-lock) and alert on `GET /api/v1/mesh/audit` -> `intact: false` | needs the operator's SIEM | an induced break pages someone |
| 24 | Observe the hosted CI (`ci`, `codeql`, `container`, `disaster-recovery-drill`) green on `main` after the GitHub billing block is cleared | GitHub account billing | Actions run URLs in the CHANGELOG |

## Added 2026-12-03: operator console

| # | Item | Why it needs the operator | Evidence |
|---|---|---|---|
| 25 | **Build and deploy the console image** (`Dockerfile.console`) with your real `VITE_OIDC_ISSUER`, `VITE_OIDC_CLIENT_ID` and, if needed, `VITE_OIDC_SCOPE`, `VITE_OIDC_REDIRECT_URI`, `VITE_OIDC_STEP_UP_ACR`, `VITE_OIDC_AUDIENCE` (Auth0 needs it); push it to your registry and deploy it behind the same host as the API (`deploy/edge/docker-compose.edge.yml`, or Helm `console.enabled` with `ingress.enabled` and `console.image.*`; [docs/deployment.md](deployment.md)). The values are public (compiled into the bundle), never secrets; CI only smoke-builds the image with placeholders | only the operator knows its issuer, client and registry | `https://<host>/` loads the console, `/api/v1/...` answers from the same origin, `/readiness` is 404 at the edge |
| 26 | **Register the console's redirect URI** (exactly the `VITE_OIDC_REDIRECT_URI` baked into the image, or the console's default) as a valid redirect/post-logout URI of the console's public PKCE client at the identity provider, with the web origin allowed | needs the operator's identity provider | a real sign-in round-trips to the console; an unregistered URI is refused by the IdP; the `step_up` ACR (if used) is issued by the IdP |

## Recurring

* Renew `authorizations/local-lab.json` before **2027-01-09** and whenever the attack catalogue
  changes (the BAS refuses to run otherwise, by design).
* Re-run the DR drill after every migration; keep the weekly workflow green.
* Review Dependabot weekly; the container and `npm audit` gates fail closed on new advisories.

## Explicitly out of scope

Multi-region active/active or failover coordination is **not implemented**. If a regional
recovery objective is required, it needs a design of its own (region topology, replicated store,
fencing across regions) and is tracked as a separate project, not as a missing step here.

The human approval states `aprobado_santiago` / `aprobado_sistema` are decided by a person; no
automation in this repository sets them.

## Added 2026-11-07: identity hardening

| # | Item | Why it needs the operator | Evidence |
|---|---|---|---|
| 14 | Set the production IdP's **access-token lifetime to at most `ART_OIDC_MAX_TOKEN_LIFETIME_SECONDS`** (default 3600 s) and issue the `platform_admin` role only to platform operators, inside `ART_PLATFORM_ORGANIZATION_ID`. For console users set it to **at least 30 minutes (30-60 min recommended)**: Keycloak's 5-minute default signs approvers out in the middle of a review | only the IdP owner can configure it; a longer lifetime makes every login fail closed | a real login succeeds; a token with `exp - iat` above the cap is refused |
| 15 | Confirm the Redis behind `ART_RATE_LIMIT_ENDPOINT` is shared by every replica (it now also holds revoked token ids) | topology is the operator's call | log in on one replica, log out, reuse the token against another replica: 401 |

## Added 2026-11-07: compliance evidence and billing

| # | Item | Why it needs the operator | Evidence |
|---|---|---|---|
| 12 | Compose `ComplianceService` with **operator attestations** (production IdP, TLS edge, SIEM, restored backups, branch protection, secret manager, vulnerability triage) and CI **test results** | the repository cannot prove production facts | `GET /api/v1/compliance/report` shows each operational gap closed with an owner, date and reference |
| 13 | If billing is used: write the **plans and subscriptions JSON files** from your commercial records (prices are your decision; none ship) and, separately, choose a **payment provider** (not built: needs credentials) | commercial decisions and credentials | `GET /api/v1/billing/usage` -> `ledger_durable: true`. The durable PostgreSQL ledger itself is **done and verified** (migration 0005, atomic across replicas) |

## Added 2026-12-02: reliability and provider wiring

| # | Item | Why it needs the operator | Evidence |
|---|---|---|---|
| 25 | **Audit volume**: Helm `audit.persistence` (on by default) needs a storage class that supports `ReadWriteMany`: the API pods, the worker and the retention CronJob all mount the same claim (each pod writes its own `<pod>.jsonl`) and are scheduled on different nodes, so a `ReadWriteOnce` claim ends in a Multi-Attach error. The chart refuses to render `accessModes: [ReadWriteOnce]` while `worker.enabled` or `retention.enabled`; the only single-writer layout is a one-replica API with the worker and retention disabled (not a production topology). With `existingClaim`, the claim itself must be `ReadWriteMany` | storage classes are the operator's | the PVC binds; a pod restart keeps `/app/var/audit/<pod>.jsonl` |
| 26 | **Secret provider**: set `ART_SECRET_PROVIDER` to `mounted` (with `ART_SECRETS_DIR`), `aws_secrets_manager` (with `AWS_REGION` and workload identity) or `hashicorp_vault` (`VAULT_ADDR`, `VAULT_TOKEN`, optional `VAULT_KV_MOUNT`); any other value now stops startup | credentials and identity are the operator's | `/readiness` `secret_provider: ok` |
| 27 | **MFA claim**: compose prod and Helm now both require step-up for run *and* mesh approvals; the IdP must emit the configured `amr`/MFA claim | IdP configuration | an approval without MFA answers 403 and logs `authentication.mfa_failure` |
| 28 | **Apply migrations `0008` and `0009`** (`0008`: indexes built `CONCURRENTLY`, no table lock; `0009`: drops the `api_idempotency` foreign key so retention keeps idempotency tombstones) and re-run `deploy/postgres/app-role.sql` (now revokes `alembic_version` from the app role); the Supabase project is still at `0007` | owner credentials | `alembic current` = `0009`; the app role gets `permission denied` on `alembic_version` |
| 29 | Set `ART_COMPLIANCE_EVIDENCE_ROOT` to a directory with the repository's evidence artifacts (or leave compliance off) and supply CI test results | the image does not ship `tests/`/`docs/` | `GET /api/v1/compliance/report` lists real evidence, test controls not `partial_evidence` |
| 30 | **Compose secret layout** changed: put the app-role DSN, broker and approval key files in `deploy/secrets/app/` and the schema-owner DSN in `deploy/secrets/owner/` (only the `migrate` service mounts it) | secrets are the operator's | `docker compose exec api ls /run/secrets` shows no `ART_DATABASE_MIGRATION_DSN` |
| 31 | **Deploy the rebuilt console and retain its patched module locks** (`deploy/console/`; GO-2026-6865 and GO-2026-6860 fixed, advisory ignores removed on 2026-12-03). Future Caddy updates must keep fixed module versions | operator's image release pipeline | `caddy build-info` contains the fixed dependencies and the console scan passes with `ignore: []`; [validation](launch-validation.md) |
