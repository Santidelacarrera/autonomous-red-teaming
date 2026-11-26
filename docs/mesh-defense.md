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

## Limits

- State (incidents, audit, idempotency, circuit-breaker counters) is **in memory**; a restart loses it.
  No PostgreSQL store, no recovery of interrupted workflows, no timeouts/retries/queues yet.
- Only the **`LabConfigAdapter` fixture** exists. No cloud/server/app connector is implemented or
  verified; those need operator credentials and explicit per-organization enablement.
- Detection/analysis/patch are **deterministic rules** over declarative key/value hardening rules —
  no LLM and no code/dependency/IAM patch generation. The identity/allowlist contract is where a
  model-backed agent would plug in; that is untested.
- Not built: HTTP API, dashboard views, maintenance windows, canary rollout, Obsidian/report export,
  separation of the execution plane into its own process/credentials.
- The audit chain is tamper-*evident* only if its head is anchored outside the writer (see
  `security/audit_chain.py`).

Run: `python -m pytest tests/unit/test_mesh.py`.
