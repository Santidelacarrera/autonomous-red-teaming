# API v1

The API is a thin FastAPI adapter over application services and durable repositories.
It exposes simulation coordination and proposals only: no endpoint applies Terraform,
OpenTofu, IAM, Kubernetes, or cloud changes.

## Local development

```powershell
$env:ART_ENV = "development"
$env:ART_SIM_OPERATIONAL_DB = "var/art-sim/operations.sqlite3"
python -m uvicorn art_sim.api.main:app --host 127.0.0.1 --port 8080
```

The local header identity provider is intentionally development-only. Send
`Authorization: Bearer development:operator:alice` for an operator or
`Bearer development:viewer:bob` for read-only access. A production profile fails to
start through this entry point. Production composition requires the OIDC provider,
shared rate limiter, durable security audit sink and explicit CORS allow-list.

OpenAPI is available at `/openapi.json`; interactive docs are provided by FastAPI at
`/docs` in this local composition.

## Endpoints

| Method | Path | Permission | Behavior |
| --- | --- | --- | --- |
| GET | `/health` | public | Liveness. |
| GET | `/readiness` | internal (probes only) | Dependency readiness. Served by the API process for orchestrator/load-balancer probes; the Caddy edge returns 404 for it, so it is not reachable from the public internet. |
| GET | `/api/v1/identity` | `simulation:read` | Returns the verified, secret-free identity context. |
| POST | `/api/v1/logout` | `simulation:read` | Audits local logout; the IdP adapter owns provider logout. |
| GET | `/api/v1/scenarios` | `simulation:read` | Lists controlled scenario IDs. |
| POST | `/api/v1/simulations` | `simulation:create` | Creates a durable run and dispatches it after commit; accepts `Idempotency-Key`. |
| GET | `/api/v1/simulations` | `simulation:read` | Bounded `limit`/`offset` list, optional status filter. |
| GET | `/api/v1/simulations/{run_id}` | `simulation:read` | Returns durable run state. |
| GET | `/api/v1/simulations/{run_id}/review` | `remediation:read` | The persisted countermeasure evidence and automated pre-approval verdict a human reviews; `409` until the worker has persisted the review gate. |
| POST | `/api/v1/simulations/{run_id}/approval` | `simulation:approve/reject` | Rate-limited durable CAS and optional MFA policy. An approval is refused (`409`) while the automated pre-approval is not `recommended_for_human_approval`; a rejection is never blocked by it. |
| POST | `/api/v1/simulations/{run_id}/cancel` | `simulation:cancel` | Idempotent cooperative cancellation; never kills a worker directly. |
| GET | `/api/v1/simulations/{run_id}/events` | `audit:read` | Safe lifecycle timeline without metadata payloads or ownership internals. |
| GET | `/api/v1/simulations/{run_id}/risk` | `risk:read` | Exposes persisted before/after values only. |
| GET | analysis/remediation/verification/report paths | corresponding read permission | Reads immutable persisted results; returns `409` until success. |
| GET | `/api/v1/billing/usage` | `billing:read` (admin) | Plan, period usage/limits and a non-binding invoice preview for the caller's organization ([compliance-and-billing](compliance-and-billing.md)). Unknown price is `null`, never 0. `409` when billing is not composed. |
| GET | `/api/v1/compliance/report` | `compliance:read` (`platform_admin` inside `ART_PLATFORM_ORGANIZATION_ID` only; any other organization gets `403`) | Control-evidence report for SOC 2 / ISO 27001 / NIST CSF / CIS (`?framework=`, `?format=json\|markdown\|pdf`). Evidence availability only, never certification. |
| GET | `/api/v1/simulations/{run_id}/exposure` | `attack_path:read` | Choke Points, minimum cut, single points of failure over the run's Shadow topology ([ctem-engine](ctem-engine.md)). Labelled `data_source: shadow-scenario-fixture`; unknown mitigation cost/time are `null`. Cross-tenant runs answer `404`. |
| GET | `/api/v1/security/status` | `security:admin` | Safe posture and redacted recent events of the caller's organization; the process-global counters (`metrics`) appear only for admins of the platform organization (`ART_PLATFORM_ORGANIZATION_ID`). |
| POST | `/api/v1/simulations/batch` | `simulation:create` | 1-10 isolated runs across selected scenarios; requires `Idempotency-Key`. A replay returns the same runs and is not counted, metered or audited again. |
| GET | `/api/v1/inventory`, `/inventory/priorities`, `/inventory/graph`, `/inventory/exposure` | `inventory:read` | Tenant inventory, explainable priorities, topology graph and Choke Points over the organization's own imported data ([inventory](inventory.md)). |
| POST | `/api/v1/inventory/import` | `inventory:write` | Imports assets, relationships and findings. `422 INVENTORY_INTEGRITY` for a dangling reference, `422 INVENTORY_SIZE_LIMIT` when a per-organization bound would be exceeded, `503 INVENTORY_STORE_UNAVAILABLE` when the store write fails (nothing written). |
| DELETE | `/api/v1/inventory/assets/{id}` | `inventory:write` | Removes one asset; `404 ASSET_NOT_FOUND`, `503 INVENTORY_STORE_UNAVAILABLE`. |
| GET | `/api/v1/attack/catalog`, `/attack/techniques/{id}` | `simulation:read` | Loaded MITRE ATT&CK release, version and upstream SHA-256 ([attack-catalog](attack-catalog.md)). |
| GET | `/api/v1/mesh/status`, `/mesh/incidents`, `/mesh/incidents/{id}`, `/mesh/audit`, `/mesh/report?format=json\|pdf` | `mesh:read` | Scope and policy expiry, incidents, hash-chained audit, cycle report ([mesh-defense](mesh-defense.md)). Audit and report are rate-limited (`analysis`). `503 MESH_STORE_UNAVAILABLE` when the store cannot be read. |
| POST | `/api/v1/mesh/scan`, `/mesh/incidents/{id}/approve`, `/reject`, `/monitor`, `/close` | `mesh:operate` | Scan an authorised asset; approve the exact patch hash (approver = token subject); `409 INCIDENT_STATE` in the wrong state. |

The concrete result paths are `/risk`, `/attack-paths`, `/blast-radius`,
`/remediations`, `/verification`, and `/report` below the simulation resource. They
intentionally do not regenerate or fabricate findings. `CREATED`, `RUNNING`,
`WAITING_APPROVAL`, `RESUMING`, and every non-successful terminal state return
`409 RESULT_NOT_AVAILABLE`.

## Example

```powershell
$headers = @{ Authorization = "Bearer development:operator:alice"; "Idempotency-Key" = "local-request-0001" }
Invoke-RestMethod -Method Post -Uri http://127.0.0.1:8080/api/v1/simulations -Headers $headers -ContentType application/json -Body '{"scenario_id":"shadow-demo"}'
```

The response is `202` with a durable `run_id` and `created` flag. The local development
composition activates its worker asynchronously; the HTTP request never runs the
workflow inline. An approval-required run advances to `waiting_approval`; only then can
the approval endpoint record one decision by compare-and-set and dispatch a resume.
Reusing an idempotency key returns the original run and does not execute it twice; the
key cannot be reused for a different scenario.

Production composition requires an explicitly injected distributed dispatcher. It
rejects the process-local dispatcher and does not invent a broker connection.

Cancellation returns `200` for the first valid request and an idempotent already-cancelled
request. Cancelling another terminal state returns `409`. `RUNNING` and `RESUMING` record
a request for the fenced worker; idle `CREATED` and `WAITING_APPROVAL` runs can become
`CANCELLED` immediately. Cancelled runs never expose fabricated results.

## Security contract

Every response has `X-Request-ID`; valid client-supplied IDs are accepted, injected IDs
are replaced. Request bodies are capped at 64 KiB by default (`ART_MAX_REQUEST_BYTES` in production): the cap is checked against `Content-Length` and also counted while the body streams, so chunked bodies without a length are refused with `413 REQUEST_TOO_LARGE` too. Pagination is
limited to 1–200, CORS is deny-by-default, and responses use `Cache-Control: no-store`,
`nosniff`, frame denial, no-referrer, restrictive CSP and Permissions Policy. HSTS is
enabled only by a validated HTTPS production profile.
Expected errors use `{ "error": { "code", "message", "request_id" } }` without stack
traces, filesystem paths, raw bodies, or secrets.
