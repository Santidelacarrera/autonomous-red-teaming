# Autonomous Red Teaming & Attack Graph Simulator

**Estado integrado (2026-12-08):** [administración, pagos y automatización](docs/saas-operations.md),
[revisión operativa del MVP](docs/mvp-operator-review.md),
[qué falta para clientes](docs/go-live-checklist.md), [veinte ciclos del MVP](docs/mvp-20-cycle-review.md),
[matriz de capacidades y brechas](PROJECT_STATUS.md),
[arquitectura](ARCHITECTURE.md) y [tracker de entrega](IMPLEMENTATION_TRACKER.md).
La [validación local de operaciones SaaS](docs/saas-validation-2026-12-08.md) registra
los resultados y las limitaciones de esta entrega.
La consola incorpora [operaciones de seguridad](docs/detection-and-playbooks.md): observaciones
autenticadas, tres reglas explicables, incidentes, playbooks sobre el inventario compartido
y resolución con evidencia posterior. Producción usa PostgreSQL y la migración 0014;
desarrollo declara su persistencia en memoria. [Validación de este ciclo](docs/enterprise-cycle-2026-12-03.md).

Actualización: [tres ciclos de revisión y entrega](docs/three-pass-review.md), incluyendo
consultas paginadas y exportación de evidencias con SHA-256 comprobado en consola y
mediante `scripts/verify_incident_archive.py`. La aceptación remota está vinculada a los
checks del commit final en la PR.

El flujo de inicio incorpora guía de inventario, formulario de observaciones con revisión
antes del envío y selección de evidencia retenida. El [colector de exports](docs/mvp-collector-cycles.md)
valida sin red por defecto y permite reanudar envíos con IDs estables. El
[preflight operativo](docs/mvp-operations-cycles.md) comprueba configuración sin revelar
secretos. El [archivo de seguridad](docs/security-retention.md) separa la conservación y
recuperación de evidencias del rol ordinario de la API. Para actualizar instalaciones,
ejecutar migraciones y volver a provisionar el rol con `deploy/postgres/app-role.sql`;
el rol de mantenimiento es opcional, separado y nunca debe usarse en la API.

Siguiente etapa de uso: [aceptación del piloto MVP](docs/mvp-pilot-acceptance.md), con
selector de hallazgos por activo, recorrido en navegador real y ensayo aislado de la
composición de producción. Las comprobaciones del entorno real se mantienen separadas.

**Current commercial assessment (2026-12-03):** see [professional and commercial readiness](docs/commercial-readiness.md)
and [current validation evidence](docs/launch-validation.md). The console now supports inventory import with an advisory
preview, tenant-wide simulation metrics and explicit unit-economics scenarios. Production operation, customer demand and
profitability still require deployment and customer evidence; historical test/scan results below are dated observations.

> **Defensive, human-gated Breach-and-Attack-Simulation (BAS) / Continuous Threat
> Exposure Management (CTEM) platform.** It maps controlled cloud/Kubernetes-like assets
> into a graph, bounds attack paths *before* AI planning, simulates MITRE ATT&CK-aligned
> decisions, and proposes remediation that a human must approve — **nothing touches real
> infrastructure.**

<p>
  <a href="https://github.com/Santidelacarrera/autonomous-red-teaming/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/Santidelacarrera/autonomous-red-teaming/actions/workflows/ci.yml/badge.svg"></a>
  <a href="https://github.com/Santidelacarrera/autonomous-red-teaming/actions/workflows/codeql.yml"><img alt="CodeQL" src="https://github.com/Santidelacarrera/autonomous-red-teaming/actions/workflows/codeql.yml/badge.svg"></a>
  <a href="https://github.com/Santidelacarrera/autonomous-red-teaming/actions/workflows/scorecard.yml"><img alt="Scorecard" src="https://github.com/Santidelacarrera/autonomous-red-teaming/actions/workflows/scorecard.yml/badge.svg"></a>
</p>
<p>
  <img alt="Python" src="https://img.shields.io/badge/python-3.11%20%7C%203.12%20%7C%203.13-3776AB?logo=python&logoColor=white">
  <img alt="FastAPI" src="https://img.shields.io/badge/API-FastAPI-009688?logo=fastapi&logoColor=white">
  <img alt="LangGraph" src="https://img.shields.io/badge/workflow-LangGraph-1C3C3C">
  <img alt="React" src="https://img.shields.io/badge/UI-React%20%2B%20Vite-61DAFB?logo=react&logoColor=black">
  <img alt="Tests" src="https://img.shields.io/badge/tests-automated%20regression%20suites-success">
  <img alt="Type checked" src="https://img.shields.io/badge/mypy-strict-blue">
  <img alt="Security" src="https://img.shields.io/badge/security-bandit%20%7C%20pip--audit%20%7C%20gitleaks%20%7C%20grype-critical">
  <img alt="Container scan" src="https://img.shields.io/badge/image%20scan-0%20fixable%20high-success">
  <img alt="License" src="https://img.shields.io/badge/license-MIT-green">
  <img alt="Scope" src="https://img.shields.io/badge/scope-simulation--only-orange">
</p>

**Audience:** security engineers, platform/SRE teams, architects, reviewers, and operators.

**This project is *not*** an exploitation framework, a cloud control plane, a deployment
engine, or an autonomous offensive tool. Production adapter *contracts* are present; vendor
services are never represented as connected when they are not.

---

### ▶ See it, then check it yourself — two commands

```bash
python -m art_sim.demo --out out/demo      # offline, no credentials, simulation only → out/demo/report.html
bash scripts/reproduce.sh --with-docker    # fresh venv from the lock, real PostgreSQL/Redis, full suite,
                                           # frontend, gitleaks, demo digest check → evidence/SUMMARY.md
```

The demo runs the real stack against a **fictional** 11-asset estate, shows the attack graph
**before and after** an approved control, explains the risk score factor by factor, tries to
bypass the human gate in six ways (all must fail), records the approval and a hash-chained
audit trail, and ends with a digest an outside reviewer can compare to the one committed here.
See [docs/demo.md](docs/demo.md), [docs/reproducibility.md](docs/reproducibility.md),
[docs/security-controls.md](docs/security-controls.md) and
[docs/integrations.md](docs/integrations.md) (what is verified against real services, and what is
explicitly still pending).

### Exposure analysis, Choke Points and business impact (offline engines)

`art_sim.exposure`, `art_sim.intel` and `art_sim.finops` turn the modelled topology into ranked,
explainable decisions: which single fix interrupts the most attack routes to the crown jewels, how
much risk remains via alternative routes, and what that means in money - using only measured,
projected or operator-supplied figures (anything else is reported as unknown). Methodology,
formulas and an honest status table: [docs/ctem-engine.md](docs/ctem-engine.md). The Choke Point analysis is exposed at
`GET /api/v1/simulations/{run_id}/exposure` (tenant-scoped, over the run's Shadow topology); the
inventory priorities expose available threat-intelligence context through
`GET /api/v1/inventory/priorities` and the Priorities console page. Standalone FinOps
scenarios remain separate from measured commercial results.

### Autonomous Mesh Defense (controlled autonomy: Detect, Understand, Remediate, Verify)

`art_sim.mesh` coordinates specialised runtime agents under a **deterministic, deny-by-default policy**: it detects a
misconfiguration on an *authorised* asset, explains the root cause (facts apart from inferences), proposes a minimal
hash-bound patch, proves it in a sandbox copy, and only then decides. Validated, reversible, **LOW-risk** changes on
allow-listed assets run on their own; everything else waits for a person who approves *that exact patch hash*. The only
mutation is a compare-and-set of one key through a restricted adapter (no shell), the result is judged on the **observed
live state**, regressions trigger a checked rollback, and every step lands in a per-tenant hash-chained audit trail
(persisted in PostgreSQL behind row-level security). JSON/PDF cycle reports count recommended, approved, executed,
rolled-back and verified separately, and resolve operator-asserted rule->technique mappings against a **versioned MITRE
ATT&CK catalog** with verified provenance.

Honest status: the core, API (`/api/v1/mesh/*`, `/api/v1/attack/*`), console page and storage are built and tested; the
only adapter is a **synthetic lab fixture**, so the production composition serves persisted incidents read-only and
answers `409 MESH_NOT_CONFIGURED` until an operator ships a connector. No LLM is involved yet. Docs:
[mesh-defense](docs/mesh-defense.md), [demo](docs/demo-mesh.md), [runbooks](docs/mesh-runbooks.md),
[ATT&CK catalog](docs/attack-catalog.md).

### Breach-and-attack simulation (lab only, written authorization required)

*Nexus Security & AI Lab.* 34 reproducible attacks in 10 scenarios (tenant isolation, injection,
prompt injection, data layer) against a **synthetic local lab**, each attempt recorded in a
tamper-evident forensic log. **No authorization file, no run.**

```bash
pip install -r requirements.lock && pip install -e . --no-deps       # install
python -m art_sim.bas --list-scenarios                                # catalogue: objective + success criterion
python -m pytest tests/security -q                                    # tests (include the gate and reproducibility)
cp authorizations/local-lab.template.json authorizations/local-lab.json   # owner completes + signs off
make bas                                                              # run -> out/bas/report.md
```

Without the file the command exits `3` and creates nothing. See [docs/bas.md](docs/bas.md) and
[docs/bas-scenarios.md](docs/bas-scenarios.md).

### ⚡ TL;DR — run the full pipeline in ~60 seconds

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.lock
.\.venv\Scripts\python.exe -m pip install -e . --no-deps
Copy-Item .env.example .env            # dev profile: header auth, SQLite, in-process worker
.\.venv\Scripts\python.exe -m uvicorn art_sim.api.main:app --reload --port 8080
```

```bash
# Smoke-test the human-gated lifecycle (dev bearer = "development:<role>:<subject>")
curl -s localhost:8080/health
curl -s -H "Authorization: Bearer development:operator:you" \
     -H "Content-Type: application/json" -H "Idempotency-Key: demo-1" \
     -d '{"scenario_id":"shadow-demo"}' localhost:8080/api/v1/simulations
```

The run advances `CREATED → RUNNING → WAITING_APPROVAL`, waits for a human decision, then
`RESUMING → SUCCEEDED` with an immutable, verified evidence set. See [§6](#6-simulation-lifecycle).

### ✅ Verified operational (last local audit)

The end-to-end pipeline was executed against a live Neo4j AuraDB Shadow instance:

| Stage | Result |
| --- | --- |
| `scripts/seed_db.py` | Shadow topology seeded (EKS → IAM role → crown-jewel DB) |
| `scripts/run_e2e.py` | Recon → MITRE planning → simulation → remediation artifact generated |
| API lifecycle | create → `waiting_approval` → human approve → `verified` → `succeeded` |
| Risk reduction | **51.0 → 0.0** (the generated IAM `Deny` policy neutralizes the simulated path) |
| Auth boundary | unauthenticated request correctly rejected (`401`) |

> **Production status: NOT READY for an unconditional production/commercial release.**
> Application adapters and hardening have dated test evidence. A specific deployment still needs
> verified identity, persistence, recovery, audit, telemetry and TLS; commercial readiness also
> requires real customer and cost evidence. See [§20](#20-production-readiness),
> [commercial readiness](docs/commercial-readiness.md) and [current validation](docs/launch-validation.md).

## 1. Project Overview

This repository implements a defensive BAS/CTEM simulation platform. It maps controlled
AWS/Kubernetes-like assets into a graph, bounds candidate paths before AI planning,
simulates MITRE ATT&CK-aligned decisions, requires human approval for remediation
proposals, verifies those proposals against an isolated model, and exposes evidence
through an API and React command center.

The design philosophy is **fail-closed, boundary-first, and honest about what is not
connected**: every external capability (identity, secrets, broker, database, audit,
telemetry, rate limiting) is a typed port with a production capability check, and the
composition root refuses to start production with a development-grade adapter.

## 2. Security Boundary

> This platform performs defensive, controlled security simulations. It does not execute attacks against real infrastructure.

All topology and execution operate on a Shadow Graph and allow-listed scenarios. Attack
paths, vulnerabilities, IAM relationships, credentials, remediation, and post-change
verification are simulated. Verification uses immutable/versioned artifacts and does not
invoke `terraform apply`, `tofu apply`, `kubectl apply`, cloud APIs, shells, payloads,
malware, persistence, credential theft, or data exfiltration.

## 3. Architecture

```mermaid
flowchart TD
    UI[React Command Center] --> API[FastAPI]
    API --> IAM[Authentication / Authorization]
    API --> SVC[Simulation Service]
    SVC --> DISP[Dispatcher]
    DISP --> BROKER[External Broker boundary]
    BROKER --> WORKERS[Worker replicas]
    WORKERS --> LG[LangGraph workflow]
    LG --> SG[Shadow Graph]
    LG --> RISK[Risk Engine]
    LG --> PATHS[Attack Paths]
    LG --> BLAST[Blast Radius]
    LG --> REM[Remediation Review]
    LG --> VERIFY[Verification]
    LG --> REPORT[Report]
    WORKERS --> STORE[Operational Store]
    API --> STORE
    AUDIT[Durable Audit / SIEM boundary] -.-> API
    OBS[External Telemetry boundary] -.-> API
    OBS -.-> WORKERS
    SECRETS[Secret Manager boundary] -.-> API
    LIMIT[Distributed Rate Limiter boundary] -.-> API
    OIDC[OIDC / JWKS] -.-> IAM
```

Development composes SQLite and an in-process queue. Production composition rejects
those adapters and requires externally supplied server-grade implementations.

## 4. Repository Structure

```text
src/art_sim/
  agents/           LangGraph recon, planner, supervisor and simulator nodes
  api/              FastAPI routes, services and composition roots
  attack/           Shadow graph and deterministic risk calculation
  blast_radius/     Simulated impact calculation
  adapters/         Opt-in production adapters (Redis limiter, OTLP, durable audit, secrets)
  domain/           Validated models, ports and domain exceptions
  infrastructure/   Neo4j/Cypher and review-only GitHub adapter
  observability/    Typed metrics, traces and logging boundaries
  platform/         Lifecycle, persistence ports, health and configuration
  remediation/      HITL, proposal generation, export and verification
  reporting/        Markdown evidence reports
  security/         OIDC, RBAC, MFA, audit, secrets, rate limit and sanitization
  worker/           Jobs, dispatch, leases, workflow and broker contracts
frontend/           React/Vite command center
scripts/            Shadow seed/E2E and artifact-manifest utilities
tests/              Unit, integration and security suites
docs/               Architecture, operations, security and recovery documentation
```

## 5. Core Components

- **API / SimulationService:** validates allow-listed single or bounded batch requests,
  persists every run before dispatch, and enforces idempotency, pagination, lifecycle and
  backend permissions. Local mixed batches rotate through five controlled Shadow routes.
- **Dispatcher / Broker:** local development queue or a provider-neutral distributed
  boundary with a bundled Redis Streams adapter (consumed by `python -m art_sim.worker.serve`);
  other brokers (RabbitMQ, Kafka, SQS) would plug into the same port.
- **Worker / LangGraph:** claims one run with a lease and fencing token, executes only a
  controlled workflow, checkpoints HITL state, and publishes one immutable result.
- **Shadow Graph:** isolated, in-memory simulation model; Neo4j is used for parameterized
  topology reads and deterministic shortest-path reduction, not real exploitation.
- **Risk, attack path and blast radius engines:** deterministic bounded analysis before
  data reaches agent planning.
- **Remediation / verification / reporting:** generates review-only IaC/policy candidates,
  verifies their simulated effect, applies deterministic automated pre-approval checks,
  and renders correlated evidence. Pre-approval never replaces HITL authorization.
- **Operational Store:** SQLite implementation for development; server-grade transaction,
  CAS, lease, fencing, checkpoint and artifact contract for production.
- **Audit / telemetry / identity / secrets:** typed provider-neutral boundaries with
  fail-closed production capability checks and no implicit vendor connection.

## 6. Simulation Lifecycle

```text
CREATED -> RUNNING -> WAITING_APPROVAL -> RESUMING -> SUCCEEDED
              |              |               |
              +--------------+---------------+--> FAILED / CANCELLED / REJECTED
```

`CREATED` is durably accepted; `RUNNING` has a fenced owner; `WAITING_APPROVAL` has a
checkpoint plus an immutable review package but no applied change; `RESUMING` continues
after one CAS-protected decision;
`SUCCEEDED` has one immutable artifact set. `FAILED`, `CANCELLED`, `REJECTED`, and the
legacy `COMPLETED` value are terminal. Exhausted retries terminate as `FAILED` with
`MAX_ATTEMPTS_EXCEEDED`; it is an error code, not a separate persisted status.

See [state machine](docs/state-machine.md).

## 7. Distributed Execution

`SimulationJobV1` is strict, versioned, size-bounded, deterministic by logical attempt,
and contains no credentials. The distributed contract covers publish, receive,
acknowledge, negative acknowledgement, delayed retry, visibility extension, delivery
attempt, correlation, health, backpressure (`max_in_flight`) and graceful close.

The operational store, not the broker alone, supplies correctness: one live owner,
expiring lease, heartbeat, monotonic fencing token, stale-worker rejection, bounded
retry/backoff/jitter, poison-job evidence, DLQ boundary, duplicate-delivery idempotency,
and cooperative durable cancellation. See [distributed execution](docs/distributed-execution.md)
and [dispatcher contract](docs/dispatcher.md).

## 8. Security Architecture

Production requires OIDC with HTTPS JWKS, asymmetric algorithm allow-list, exact issuer
and audience, required `exp`/`nbf`/`iat`/`sub`, rotating key cache, locally derived RBAC,
and an explicit trusted MFA claim for approval. Sensitive approval decisions use HMAC
evidence, lifecycle checks, CAS and replay protection. Rate limiting is per network key,
subject and sensitive endpoint; production rejects process-local limiting.

Secrets are referenced by name, resolved asynchronously at startup, length-validated,
redacted, and excluded from API responses, jobs, audit and telemetry. HTTP controls
include request-size limits, restrictive CORS, generic error envelopes, security headers
(`Content-Security-Policy`, `X-Content-Type-Options`, `Referrer-Policy`, `X-Frame-Options`,
`Permissions-Policy`), request correlation and production HSTS. The React command center
ships a strict CSP injected into the production build (`default-src 'none'`, no inline
scripts), while the dev server keeps HMR. Static analysis (`bandit`) runs on first-party
Python in CI. See [security architecture](docs/security-architecture.md).

## 9. Persistence

### Development

`SqliteOperationalStore` uses WAL and transactional CAS for a single-node development
runtime. It is explicitly `SINGLE_NODE` and is rejected by production composition.

### Production

`ServerOperationalStore` and `ServerDatabaseSettings` define a PostgreSQL/equivalent
boundary for transactions, row locking/CAS, concurrent leases, fencing, durable state,
immutable artifacts, correlated audit, checkpoints and recovery. The PostgreSQL adapter
(`art_sim.adapters.postgres_store.PostgresOperationalStore`, Alembic migrations, forced row-level
security under an unprivileged role) is included and verified against a real PostgreSQL; only the
operator's managed database remains external (see [go-live checklist](docs/go-live-checklist.md)).

## 10. API

`/health` and `/readiness` need no bearer token at the application. The shipped edge (`deploy/edge/Caddyfile*`) answers `404` for `/readiness`, which is for the orchestrator only (pod-local). Other routes require bearer authentication; object
data is limited to the controlled scenario catalog and persisted run identifiers.

| Method | Path | Purpose | Required permission / lifecycle |
| --- | --- | --- | --- |
| GET | `/health` | Process liveness only | Public |
| GET | `/readiness` | Required dependency readiness | No bearer token in the app; `404` at the shipped edge; 503 when unavailable |
| GET | `/api/v1/identity` | Verified caller context | `simulation:read` |
| POST | `/api/v1/logout` | End local session context | `simulation:read` |
| GET | `/api/v1/scenarios` | Allow-listed Shadow scenarios | `simulation:read` |
| POST | `/api/v1/simulations` | Create/idempotently dispatch | `simulation:create`; configured scenario |
| POST | `/api/v1/simulations/batch` | Create 1–10 isolated runs across selected scenarios | `simulation:create`; configured scenarios; idempotency key |
| GET | `/api/v1/simulations` | Paginated run list | `simulation:read` |
| GET | `/api/v1/simulations/{run_id}` | Run lifecycle | `simulation:read` |
| POST | `/api/v1/simulations/{run_id}/approval` | Approve/reject checkpoint | approve/reject permission; waiting state; MFA when configured |
| POST | `/api/v1/simulations/{run_id}/cancel` | Cooperative cancellation | `simulation:cancel`; non-terminal run |
| GET | `/api/v1/simulations/{run_id}/risk` | Risk evidence | `risk:read`; result available |
| GET | `/api/v1/simulations/{run_id}/attack-paths` | Simulated paths | `attack_path:read`; result available |
| GET | `/api/v1/billing/usage` | Plan, usage per billing period, non-binding invoice preview | `billing:read` (admin); own organization only |
| GET | `/api/v1/compliance/report` | SOC 2 / ISO 27001 / NIST CSF / CIS control-evidence report | `compliance:read` (`platform_admin` inside `ART_PLATFORM_ORGANIZATION_ID` only) |
| GET | `/api/v1/simulations/{run_id}/exposure` | Choke Points, min-cut, single points of failure | `attack_path:read`; tenant-scoped |
| GET | `/api/v1/simulations/{run_id}/blast-radius` | Simulated impact | `blast_radius:read`; result available |
| GET | `/api/v1/simulations/{run_id}/remediations` | Review-only candidates | `remediation:read`; result available |
| GET | `/api/v1/simulations/{run_id}/review` | Countermeasure, digest and simulated before/after evidence | `remediation:read`; persisted review available |
| GET | `/api/v1/simulations/{run_id}/verification` | Simulated verification | `verification:read`; result available |
| GET | `/api/v1/simulations/{run_id}/report` | Markdown report | `report:read`; result available |
| GET | `/api/v1/simulations/{run_id}/events` | Safe timeline | `audit:read` |
| GET | `/api/v1/security/status` | Security state/audit summary | `security:admin` |
| GET | `/api/v1/inventory`, `/inventory/priorities`, `/inventory/graph`, `/inventory/exposure` | Tenant inventory, explainable priorities, Choke Points | `inventory:read`; own organization only |
| POST/DELETE | `/api/v1/inventory/import`, `/inventory/assets/{id}` | Import / remove assets, relationships, findings | `inventory:write` |
| GET | `/api/v1/attack/catalog`, `/attack/techniques/{id}` | Loaded MITRE ATT&CK release and its provenance; one technique | `simulation:read` |
| GET | `/api/v1/mesh/status`, `/mesh/incidents`, `/mesh/incidents/{id}`, `/mesh/audit`, `/mesh/report` | Mesh scope and policy expiry, incidents, hash-chained audit, JSON/PDF cycle report | `mesh:read`; own organization only |
| POST | `/api/v1/mesh/scan`, `/mesh/incidents/{id}/approve`, `/reject`, `/monitor`, `/close` | Scan an authorised asset; approve the exact patch hash; reject; observation check; human closure | `mesh:operate`; approver = token subject |

## 11. Frontend

The React/Vite command center signs in with a built-in browser OIDC Authorization Code + PKCE
adapter (configured at build time with `VITE_OIDC_ISSUER` and `VITE_OIDC_CLIENT_ID`; the access token
stays in memory), protects routes, hides actions that the role cannot perform, polls only active runs with
bounded backoff, supports cancellation, and stops polling terminal states. HITL approval
requires an immutable review package, a passing automated recommendation and a reviewer
rationale. Batch creation supports 1–10 runs while decisions remain individual. It talks
only to the API and cannot invoke infrastructure tooling. The development bearer identity is
available in any build with `VITE_AUTH_MODE=development` (the default under `vite dev`); the backend
rejects those tokens outside the development profile. See [frontend](docs/frontend.md).

## 12. Configuration

Copy `.env.example` for local development. `.env.production.example` contains only
non-secret provider references/placeholders; actual credentials belong in an external
secret manager. The authoritative loaders are `SecuritySettings.from_environment()` and
`ProductionDependencySettings.from_environment()`.

Key groups are:

- `ART_ENV`, `ART_SIM_OPERATIONAL_DB`, `ART_AUTH_MODE`;
- `ART_OIDC_*`, `ART_CORS_ALLOWED_ORIGINS`, `ART_*_REQUESTS_PER_MINUTE`;
- `ART_BROKER_*`, `ART_DATABASE_*`, `ART_SECRET_PROVIDER`;
- `ART_AUDIT_*`, `ART_TELEMETRY_PROVIDER`, `ART_RATE_LIMIT_PROVIDER`;
- `ART_*_RETENTION_DAYS`, `ART_TLS_TERMINATED_UPSTREAM`,
  `ART_TRUSTED_PROXY_HOPS`, `ART_MAX_REQUEST_BYTES`;
- local Shadow E2E only: `NEO4J_URI`, `NEO4J_USER`, `NEO4J_PASSWORD`;
- frontend: `VITE_API_BASE_URL`, `VITE_BACKEND_URL`, `VITE_AUTH_MODE`,
  `VITE_POLL_INTERVAL_MS`, `VITE_OIDC_ISSUER`, `VITE_OIDC_CLIENT_ID`, `VITE_OIDC_SCOPE`,
  `VITE_OIDC_AUDIENCE`, `VITE_OIDC_REDIRECT_URI`, `VITE_OIDC_STEP_UP_ACR`.

See [configuration](docs/configuration.md) for validation and trust boundaries.

## 13. Local Development

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.lock
.\.venv\Scripts\python.exe -m pip install -e . --no-deps
Copy-Item .env.example .env
.\.venv\Scripts\python.exe -m uvicorn art_sim.api.main:app --reload --port 8080
```

Or run the whole hardened stack in one command with Docker (add `--profile shadow` to also
start a local Neo4j for the seed/E2E scripts):

```bash
docker compose up --build          # API on http://127.0.0.1:8080
```

A [`Makefile`](Makefile) wraps the common tasks (`make check` runs lint + typecheck +
security + tests; `make docker-scan` builds and scans the image). On Windows, run it under
Git Bash/WSL or use the PowerShell commands shown here.

In another terminal:

```powershell
Set-Location frontend
npm ci
npm run dev
```

Validation and the optional Neo4j-backed Shadow E2E:

```powershell
.\.venv\Scripts\python.exe -m pytest
.\.venv\Scripts\python.exe -m ruff check .
.\.venv\Scripts\python.exe -m mypy .
.\.venv\Scripts\python.exe scripts/seed_db.py
.\.venv\Scripts\python.exe scripts/run_e2e.py
```

The seed/E2E scripts require an explicitly configured local Shadow Neo4j instance and do
not mutate cloud or Kubernetes infrastructure.

## 14. Production Deployment

```text
Internet
  -> TLS / API Gateway / WAF
  -> FastAPI replicas
  -> Distributed Broker
  -> Worker replicas
  -> PostgreSQL/equivalent
  -> Secret Manager + OIDC + Distributed Rate Limiter + SIEM + OpenTelemetry
```

The production ASGI entrypoint is `art_sim.api.serve`, which builds the fail-closed app from
the real adapters via the composition root `art_sim.api.compose.build_production_app()`.
The production worker is `python -m art_sim.worker.serve` (Helm `worker.enabled`, the `worker`
service in `docker-compose.prod.yml`); without it approved runs are accepted but never executed.

- **Kubernetes:** a Helm chart under [`deploy/helm/art-sim`](deploy/helm/art-sim) deploys the
  hardened image (non-root, read-only rootfs, dropped capabilities, seccomp), `/health` and
  `/readiness` probes, an HPA, a PodDisruptionBudget, a restrictive NetworkPolicy, and a
  projected secret volume. `helm lint` and `helm template` pass.
- **Compose:** [`docker-compose.prod.yml`](docker-compose.prod.yml) runs the production app
  wired to PostgreSQL, Redis (broker + limiter) and an OTLP collector. Validated end-to-end:
  the container starts and `/readiness` reports `database`, `broker`, `secret_provider`,
  `rate_limiter`, `audit` and `telemetry` all `ok` — only `identity_provider` needs a live
  OIDC tenant.

Every vendor service behind the application image is a deployment-owned dependency. Production
still requires readiness gating, graceful drain, backup/restore verification, rollback to a
compatible image/schema, and separate worker/API scaling. See [deployment](docs/deployment.md).

## 15. Observability

Typed events expose safe structured logs, metrics and traces correlated by `request_id`,
`run_id`, `trace_id`, and `worker_id`; a fencing token is included only in operational
ownership evidence. The metric vocabulary includes started/succeeded/failed/cancelled/
recovered simulations, duration, lease expiry, fencing rejection, approval latency,
result persistence, broker/database failures, poison jobs, retries and active workers.
Production requires an external telemetry adapter; no OpenTelemetry or Prometheus backend
is claimed as connected.

## 16. Reliability

External calls use bounded retry with exponential backoff and jitter. Durable ownership
uses leases, heartbeats and fencing. Native LangGraph checkpoints support restart at HITL
boundaries. Cancellation is durable and CAS-controlled. Result artifacts are immutable
and publication rolls back on workflow/version conflict. API and worker shutdown drain
accepted work and close injected dependencies.

## 17. Testing

The local audit executes unit, integration, security, concurrency, recovery,
frontend and controlled Shadow E2E suites. The current verified count (2026-12-01, real PostgreSQL 16 and Redis 7) is **1,100+ backend
tests passed** (the skips are listed with their reason) and **62 frontend tests**; Ruff, strict Mypy, `bandit` (0 findings), frontend
lint/typecheck/build, `pip-audit`, `npm audit` and a full-history Gitleaks scan pass.
`bash scripts/reproduce.sh` regenerates this evidence and lists every skip with its reason. The pinned Docker image builds,
runs under the hardened invocation, passes local health/readiness and shuts down cleanly.
The Grype image scan now **passes** the configured `high` gate: the runtime stage applies
`apt-get upgrade`, closing every OS CVE with an available fix (**0 fixable High/Critical**),
and the scan policy ([.grype.yaml](.grype.yaml)) fails only on *fixable* findings with a
single documented disposition for a CPython CVE whose only fix is a pre-release. See
[test matrix](docs/test-matrix.md).

## 18. Security Testing

Targeted tests cover OIDC/JWT/JWKS rotation, issuer/audience/time/algorithm checks, RBAC,
MFA, approval HMAC and replay/CAS behavior, secret redaction, process-vs-distributed
capabilities, lease expiry, fencing, stale workers, duplicate delivery, poison jobs,
cancellation races, result publication races, checkpoint corruption and restart recovery —
and, since the 2026-10-09 validation pass, approval **expiry**, organization **isolation**,
signature tampering/replay, **lifecycle integrity** (invalid transitions change nothing, on
SQLite and PostgreSQL), mid-graph **crash recovery**, and a **tamper-evident audit log**
(gaps/duplicates/edits/truncation, SIEM reconciliation). Each control is listed with its positive
and negative tests in [docs/security-controls.md](docs/security-controls.md).

## 19. Threat Model

The [threat model](docs/threat-model.md) records assets, attackers, preconditions, attack
surfaces, controls, detection, residual risk and mitigation for worker compromise, replay,
races, credential leakage, malicious scenarios, API abuse, tampering and denial of service.

## 20. Production Readiness

See the objective [production-readiness matrix](docs/production-readiness.md). Application
boundaries are implemented, but mandatory broker, server database, Secret Manager, OIDC
tenant, distributed rate limiter, SIEM, telemetry backend and TLS edge are not connected.
Current overall status: **NOT READY for an unconditional production/commercial release.**
Adapter implementation is supported by local and integration tests, with dated container scan evidence.
Production vendor services, deployment-specific recovery/security checks, payment processing and paid-customer
validation remain necessary. See [commercial readiness](docs/commercial-readiness.md) for acceptance criteria.

Operator tooling now includes [private onboarding bundles](docs/customer-onboarding.md),
[test-only Checkout/signature verification](docs/test-payment-integration.md),
[private metrics and initial alert rules](docs/mvp-monitoring.md) and a
[revision-bound customer evidence checker](docs/customer-acceptance.md).
These tools do not provision a customer IdP, collect real payments or replace customer acceptance.

**Historical update 2026-11-05 (application adapter coverage).** The database
now enforces the tenant boundary itself (forced row-level security, migration `0003`; the BAS
finding `DS-RLS-POSTURE` flips to `blocked`), the runtime image can run its own migrations and
retention job, the application runs as an unprivileged database role distinct from the schema
owner, and the weekly DR drill (which had started failing on the hosted runner) is
version-independent again. What remains is exactly the list in the
[go-live checklist](docs/go-live-checklist.md): things only the operator's infrastructure can
provide. The status line is unchanged on purpose.

### Validated locally

Application tests/static analysis, frontend build, dependency audits, Shadow E2E, source
SBOMs/hashes, immutable base/action references, Docker build, image inspection, hardened
runtime, container health/readiness/SIGTERM and Syft image SBOM generation.

### Validated with external infrastructure

Hosted GitHub Actions: the `ci`, `codeql`, and `scorecard` workflows complete successfully
on `main`, exercising the container build, Grype `high` gate, SBOMs, and the build-provenance
attestation step on GitHub-hosted runners. No production vendor service (broker, database,
secret manager, OIDC tenant, SIEM, telemetry) was connected; those remain deployment-owned.

### Ready with external dependency

OIDC validation, production composition, distributed-worker/store/broker/secret/limiter/
audit/telemetry boundaries, TLS edge contract, Anchore gates and GitHub provenance config.

### Not yet validated

Multi-region recovery remains unimplemented. PostgreSQL (incl. migrations and the executed
backup/restore drill), Redis (broker, limiter, DLQ), an OpenTelemetry Collector and Vault are now
verified against **real servers**, and AWS Secrets Manager against its API emulation; see
[`docs/integrations.md`](docs/integrations.md) for the exact evidence and for the list that is
**explicitly still pending** — above all a live OIDC tenant that issues a trustworthy
organization claim, a production SIEM, a real monitoring backend and managed databases. Helm
rendering, hosted-CI runs of the DR drill and container-provenance verification, and the Grype
gate (which needs the Debian mirrors a restricted network can deny) were not observed from this
environment.

## 21. Operational Runbooks

- [Startup, shutdown and outage response](docs/operations.md)
- [Worker recovery](docs/worker-recovery.md)
- [Broker/dispatcher semantics](docs/dispatcher.md)
- [Disaster recovery](docs/disaster-recovery.md)
- [Security operations and secret rotation](docs/security-operations.md)
- [Deployment and rollback](docs/deployment.md)

## 22. Supply Chain Security

Python ships a **hash-complete** runtime lockfile installed with `--require-hashes` (the
image fails to build if any dependency is tampered with or a hash is missing), an exact
development lockfile, and npm uses `package-lock.json`. [Dependabot](.github/dependabot.yml)
keeps pip, npm, GitHub Actions and the base image patched weekly, [CodeQL](.github/workflows/codeql.yml)
runs `security-extended` analysis on Python and TypeScript, and a [pre-commit](.pre-commit-config.yaml)
config runs Ruff, Bandit, Gitleaks and private-key detection before code leaves a machine. CI runs
Ruff, Mypy, Pytest, Bandit, frontend checks, `pip-audit`, `npm audit`, Gitleaks, wheel build,
CycloneDX SBOM generation, SHA-256 evidence, container build and Anchore image scan.
The release audit generated and validated local CycloneDX Python/frontend/image SBOMs plus
a SHA-256 manifest under ignored `var/audit/`. Grype 0.119.0 and Syft 1.52.0 are versioned
explicitly in CI; the local Grype result fails the `high` cutoff.
All Actions use immutable commit SHAs. GitHub artifact provenance is configured for
`push` for release artifacts, and, for the container image specifically, is now generated
and independently re-verified by a separate job (`attest-container` ->
`verify-container-provenance`) in the same workflow — see
[`docs/supply-chain.md`](docs/supply-chain.md) for what remains unexecuted until a hosted
run actually happens.

## 23. Docker

```powershell
docker build -t art-sim:local .
docker run --rm --read-only `
  --tmpfs /tmp:rw,noexec,nosuid,nodev,size=64m `
  --tmpfs /app/var:rw,noexec,nosuid,nodev,size=64m,uid=10001,gid=10001 `
  --cap-drop ALL --security-opt no-new-privileges:true `
  --pids-limit 128 --memory 512m --cpus 1 `
  -e ART_ENV=development -p 127.0.0.1:8080:8080 art-sim:local `
  uvicorn art_sim.api.main:app --host 0.0.0.0 --port 8080
```

The image's default command is the fail-closed production entrypoint (`python -m art_sim.api.serve`), which
refuses to start without a complete production configuration. The development composition, whose
`Bearer development:<role>:<subject>` tokens are forgeable by design, must be requested explicitly as above.

The multi-stage image installs the runtime lock only, runs as UID/GID 10001, excludes
`.env`, defines `/health`, and uses `SIGTERM`. Python 3.13.18/Trixie is pinned by immutable
manifest-list digest. The validated invocation used a read-only root filesystem, tmpfs at
`/tmp` and `/app/var`, zero capabilities, `no-new-privileges`, seccomp and bounded PID/CPU/
memory. Health and readiness returned 200 and SIGTERM exited 0. The runtime stage runs
`apt-get upgrade` so the image ships with every fixable OS CVE closed, and the Grype gate
([.grype.yaml](.grype.yaml)) passes the `high` threshold.

## 24. CI/CD

`.github/workflows/ci.yml` defines frontend lint/typecheck/test/build/audit, backend
Ruff/Mypy/Pytest/audit/wheel, Gitleaks, SBOMs, artifact hashing, container build, image
scanning and GitHub artifact attestation. A separate [`codeql.yml`](.github/workflows/codeql.yml)
workflow runs `security-extended` static analysis on pushes, PRs and a weekly schedule, and
[Dependabot](.github/dependabot.yml) opens grouped weekly dependency PRs. Third-party Actions
are commit-pinned. The hosted pipeline is **green on GitHub Actions** for `main` — `ci`,
`codeql`, and `scorecard` all complete successfully, including the container build, the Grype
`high` gate, SBOM generation, and the build-provenance attestation step. The container image
itself is now pushed to GHCR by digest, attested (`attest-container`), and independently
re-verified by a separate `verify-container-provenance` job — `scripts/verify_image_provenance.py`
runs the same `gh attestation verify` check and is meant to run again immediately before
promoting a specific digest to a production cluster.

## 25. Failure Modes

| Failure | Expected behavior |
| --- | --- |
| Broker not configured | Startup composition rejection / `BROKER_NOT_CONFIGURED` |
| Broker unavailable | Bounded retry, readiness 503, safe `BROKER_UNAVAILABLE` |
| Broker operation rejected | Safe `BROKER_OPERATION_FAILED`; no internal detail |
| Database unavailable | Readiness failure; no success publication |
| Secret unavailable | Startup/readiness fail closed |
| Worker crash | Lease expiry and fenced recovery |
| Stale worker | Fencing rejection |
| Duplicate message | Idempotent claim/no duplicate result |
| Poison job | Safe DLQ record and terminal failure |
| Approval replay/race | CAS rejection; one decision |
| Cancel race | Deterministic terminal CAS; no result after cancellation wins |
| Corrupt checkpoint | Explicit safe recovery failure |
| Telemetry/audit unavailable | Readiness failure in production; no secret fallback payload |

## 26. Security Guarantees

The code path has no arbitrary command execution, real exploit execution, remediation
apply, cloud/Kubernetes mutation, credential exfiltration, or offensive persistence.
Backend authorization is authoritative. Production secrets fail closed. Fencing rejects
stale ownership, successful results are immutable, and audit schemas reject credential-
shaped metadata. These guarantees do not replace deployment hardening or external-service
security.

## 27. Known Limitations

- Every application-side adapter now has at least one concrete implementation: a **Redis
  distributed rate limiter** ([`redis_rate_limiter`](src/art_sim/adapters/redis_rate_limiter.py),
  `pip install .[redis]`), an **OpenTelemetry/OTLP telemetry sink**
  ([`otlp_telemetry`](src/art_sim/adapters/otlp_telemetry.py), `pip install .[telemetry]`), a
  durable **append-only audit sink** ([`jsonl_audit_sink`](src/art_sim/adapters/jsonl_audit_sink.py))
  plus a **direct SIEM-forwarding** variant
  ([`siem_http_audit_sink`](src/art_sim/adapters/siem_http_audit_sink.py)), a path-traversal-safe
  **mounted-secrets provider** ([`mounted_secret_provider`](src/art_sim/adapters/mounted_secret_provider.py))
  plus **AWS Secrets Manager** and **HashiCorp Vault** adapters
  ([`aws_secrets_manager_provider`](src/art_sim/adapters/aws_secrets_manager_provider.py)
  `pip install .[aws]`,
  [`vault_secret_provider`](src/art_sim/adapters/vault_secret_provider.py) `pip install .[vault]`),
  a **Redis Streams broker** transport + consumer
  ([`redis_streams_broker`](src/art_sim/adapters/redis_streams_broker.py); consumer groups,
  visibility redelivery via `XAUTOCLAIM`, dead-letter stream + retention purge), and a
  server-grade **PostgreSQL operational store**
  ([`postgres_store`](src/art_sim/adapters/postgres_store.py); asyncpg, `FOR UPDATE` row
  locks, leases/fencing/CAS, retention purge methods, `pip install .[postgres]`) with
  versioned **Alembic migrations** (`migrations/`, `pip install .[migrations]`). GCP Secret
  Manager and Azure Key Vault remain declared as provider enum values
  (`SecretManagerProvider`) with no concrete adapter yet. What remains is connecting the
  implemented adapters to live vendor services and a real OIDC tenant, which are
  deployment-owned.
- An **automated data-retention purge job** ([`art_sim.retention.job`](src/art_sim/retention/job.py))
  now enforces the `ART_*_RETENTION_DAYS` policy table in
  [`docs/data-retention.md`](docs/data-retention.md); it is dry-run by default and the Helm
  `CronJob` that schedules it is disabled until an operator opts in.
- An **executable disaster-recovery drill** ([`scripts/backup_restore_drill.sh`](scripts/backup_restore_drill.sh),
  scheduled weekly) and **TLS edge configuration** (Helm `Ingress` + a Caddy compose
  overlay, see [`docs/tls-edge.md`](docs/tls-edge.md)) replace what were previously only
  written procedures.
- The container image is now pushed to GHCR by digest, attested, and **independently
  re-verified** by a separate CI job and [`scripts/verify_image_provenance.py`](scripts/verify_image_provenance.py)
  — see [`docs/supply-chain.md`](docs/supply-chain.md) for what "independent" means here and
  what is still only configured rather than executed against a hosted runner.
- The runtime lock (`requirements-runtime.lock`, shipped in the image) is hash-complete and
  installed with `--require-hashes`; the dev/CI lock (`requirements.lock`) is exact-pinned
  but intentionally not hash-complete so ad-hoc CI tooling can be added on the same command.
  The new adapters' dependencies (`boto3`, `hvac`, `alembic`, `sqlalchemy`) are declared in
  `pyproject.toml`'s extras but not yet in `requirements.lock`'s resolved graph — see
  `docs/supply-chain.md`.
- The Grype image scan passes the `high` gate: the runtime stage applies `apt-get upgrade`
  (0 fixable High/Critical) and [.grype.yaml](.grype.yaml) fails only on fixable findings.
  Remaining matches are Medium/Low or OS CVEs with no upstream fix, tracked by severity.

## 28. Roadmap

### Implemented

Simulation-only graph/agent workflow, HITL, API/UI, local durable worker, broker/database/
secret/audit/telemetry/rate-limit contracts, production capability checks, readiness,
failure/concurrency/recovery tests, lockfiles and CI supply-chain gates, concrete AWS
Secrets Manager/Vault/mounted secret adapters, a direct-SIEM-forward audit sink, versioned
PostgreSQL migrations, an automated data-retention purge job, an executable backup/restore
drill, TLS edge configuration (Helm Ingress + Caddy overlay), and independently-verified
container provenance.

### External Integration

Connect the implemented adapters to live vendor services (a real OIDC tenant, a production
Postgres/Redis/Vault/AWS account, a real SIEM endpoint), run the new migration/retention/DR
suites against them, execute the hosted `ci`/`dr-drill` workflows at least once, and
regenerate `requirements.lock` with the new adapters' dependencies resolved.

### Future

Multi-region ownership semantics, organization-specific compliance retention beyond the
generic day-count policy already enforced, GCP Secret Manager/Azure Key Vault adapters, and
measured capacity/load targets. Future work must preserve simulation-only scope.

## 29. License

Released under the [MIT License](LICENSE) © 2026 Santiago de la Carrera. The license file
also carries a non-binding defensive-use notice: this is a simulation-only platform meant
for authorized security testing, education, and CTEM/blue-team workflows.
