# Autonomous Mesh Defense (core)

`art_sim.mesh` is the control plane of the *Detect → Understand → Remediate → Verify* loop at
**Nivel 2 — Controlled Autonomy**. It is a tested core, not a finished product: see
[Limits](#limits) before claiming anything about it.

## Flow

`scan(asset)` → Detection → Analysis → Patch → Validation (sandbox copy) → **Policy decision** →
Controlled execution → Verification → (rollback) → Monitoring. State machine: the 18 states of the
brief (`models.TRANSITIONS`); any other transition raises.

| Policy decision | What happens |
|---|---|
| `ALLOW_AUTOMATIC` | Only if: confirmed finding, validation `PASSED` for *this* artifact hash, change risk `LOW`, reversible, asset/environment/key allow-listed, policy unexpired |
| `REQUIRE_HUMAN_APPROVAL` | Medium+ risk, irreversible, or not-confirmed finding. Runs only with a valid `Approval` |
| `DENY` | No/expired policy, tenant mismatch, scope violation, tampered artifact, failed/blocked validation, engine error |
| `INSUFFICIENT_CONTEXT` | Missing/inconclusive validation, unconfirmed finding, undetermined change risk |

An `Approval` is valid only for one artifact SHA-256, asset, environment, organization and time
window; the approver must be a `user:` identity different from the proposer. `Policy.auto_max_risk`
cannot be set above `LOW` (validated at construction).

## Controls (each has a test; the key ones were mutation-checked)

- **No generic execution.** The only mutation is `ConfigChange` — compare-and-set of one key — via
  `ConfigAdapter` (`environment_of/read/snapshot/compare_and_set/restore_key`). No shell, no free text.
- **Agents cannot act.** `agents.ALLOWLIST` has no approve/execute/policy tool; `DEFENSE` may only
  *request* execution. Handoffs go through `MessageBus` (route, tenant, expiry, duplicate checks).
- **Execution re-checks everything**: audit writable, tenant, artifact digest, policy *now*, environment,
  per-asset circuit breaker, idempotency by artifact hash, snapshot, compare-and-set (any failed
  precondition restores the keys already changed).
- **Verification reads the live state** after execution, never the adapter's return value. New
  violations ⇒ rollback if `Policy.auto_rollback` and the change is reversible; the post-rollback
  state is checked against the baseline, otherwise the incident is `BLOCKED` (manual).
  `rollback()` refuses to guess if a key drifted (`MANUAL_INTERVENTION`).
- **Audit**: per-organization hash chain (reuses `security.audit_chain`); events hold ids/hashes only.
- Deduplication keeps one open incident per `(asset, rule)`; a `BLOCKED` incident stays open until closed,
  so a failing fix cannot loop.

## API, persistence and console

| Endpoint | Permission | Notes |
|---|---|---|
| `GET /api/v1/mesh/incidents`, `/incidents/{id}`, `/audit` | `mesh:read` (all roles) | tenant-scoped; `audit` reports whether the hash chain verifies |
| `POST /api/v1/mesh/scan` `{asset_id}` | `mesh:operate` (operator, admin) | asset must be in the organization's policy allowlist, else `403 MESH_OUT_OF_SCOPE` |
| `POST /api/v1/mesh/incidents/{id}/approve` `{artifact_sha256}` | `mesh:operate` | approver = authenticated subject (`user:<subject>`), never a body field; `409 APPROVAL_NOT_ACCEPTED` if it does not apply |
| `GET /api/v1/mesh/status` | `mesh:read` | the organization's scope and **policy expiry** (an expired policy denies every change); the console shows it as a banner |
| `POST /api/v1/mesh/incidents/{id}/reject` | `mesh:operate` | closes without applying |
| `POST /api/v1/mesh/incidents/{id}/monitor` | `mesh:operate` | observation tick: recurrence/new violations block it; a clean window closes it |
| `POST /api/v1/mesh/incidents/{id}/close` | `mesh:operate` | human closure of a blocked/verified/rejected incident; reopens detection for that finding |
| `GET /api/v1/mesh/incidents?limit&offset`, `GET /api/v1/mesh/report?format=json\|pdf` | `mesh:read` | paginated (most recent first); the report counts each stage separately |

- State is persisted by `MeshStore`: `InMemoryMeshStore` (development) or `PostgresMeshStore` (migration `0006`,
  forced RLS; `mesh_audit` has SELECT/INSERT policies only, so the application role cannot UPDATE or DELETE audit rows).
- Every mutation runs under a per-organization lock (PostgreSQL session advisory lock across replicas), reads only the
  open/recent incidents and the audit tail after a verified head, acts, and commits incidents plus new audit events in
  one transaction. The whole chain is re-verified on the first mutation after a start and every 15 minutes; a chain
  that does not verify blocks mutations (fail closed). A restart resumes from stored state: dedup, idempotency and the
  circuit breaker (a sliding window: `max_executions_per_asset` per `execution_window_minutes`) are rebuilt from
  persisted executions. Closed incidents are history and do not count toward the 5,000 open-incident bound.
- The development composition wires a synthetic **lab fixture** (`art_sim.mesh.lab`) so the three outcomes can be
  seen: an automatic low-risk fix, a fix that waits for a person, and a finding with undetermined risk that never runs.
  The production composition wires the durable store but **no connector**: it serves persisted incidents and answers
  `409 MESH_NOT_CONFIGURED` to scan/approve/reject until an operator-supplied connector exists.
- Console: **Mesh defense** page (facts vs. inference, proposed change, validation checks, history, approve/reject).

## Limits

- Only the **`LabConfigAdapter` fixture** exists. No cloud/server/app connector is implemented or verified; those
  need operator credentials and explicit per-organization enablement. Production therefore cannot execute anything.
- The workflow is synchronous: no timeouts, retries, queues or recovery of a process killed *mid-pipeline*
  (a half-finished incident is re-evaluated by the next scan; compare-and-set keeps a repeat harmless).
- No scheduler ships for observation checks; see [runbooks](mesh-runbooks.md).
- Detection/analysis/patch are **deterministic rules** over declarative key/value hardening rules —
  no LLM and no code/dependency/IAM patch generation. The identity/allowlist contract is where a
  model-backed agent would plug in; that is untested.
- Not built: maintenance windows, canary rollout, PDF/JSON report of the mesh cycle, dashboard charts, separation of
  the execution plane into its own process/credentials, per-organization policy management through the API
  (policies come from the connector factory, i.e. operator code/config).
- The audit chain is tamper-*evident* only if its head is anchored outside the writer (see
  `security/audit_chain.py`).

Run: `python -m pytest tests/unit/test_mesh.py tests/unit/test_mesh_service.py tests/unit/test_mesh_api.py`
(and `tests/integration/test_postgres_mesh.py` with `ART_PG_TEST_DSN`).
