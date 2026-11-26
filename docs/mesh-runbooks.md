# Mesh defense: security and recovery runbooks

Operational procedures for [Autonomous Mesh Defense](mesh-defense.md). Every procedure says what the platform
will and will not do on its own; none of them needs a model or a shell on the asset.

## 0. Before any connector exists
The production composition wires the durable store **without a connector**: it serves persisted incidents and
answers `409 MESH_NOT_CONFIGURED` to scan/approve/reject/close/monitor. That is the intended safe default. Nothing
can change an asset until an operator ships a connector (section 6).

## 1. The audit chain reports `FAILED verification`
Symptom: `GET /api/v1/mesh/audit` returns `"intact": false`; the console banner is red; mutations answer
`503 MESH_AUDIT_UNAVAILABLE` ("nothing was executed").
1. Treat it as a security incident: the application role cannot UPDATE/DELETE `mesh_audit` (RLS), so a break means a
   privileged database actor, a restore from a bad backup, or a bug.
2. Compare with the shipped copy / SIEM and the last anchored head (`scripts/verify_audit_log.py` for the file sink;
   for `mesh_audit`, recompute with `art_sim.mesh.audit.verify_envelopes`).
3. Do **not** edit rows to "repair" it. Restore the organization's `mesh_audit` from the last good backup or accept
   a documented fork and re-anchor; the platform keeps refusing mutations until the stored chain verifies.
Verification cost: the first mutation after a start, and every 15 minutes, re-reads and verifies the whole chain;
other mutations read only the new tail after a verified head.

## 2. An incident is `BLOCKED`
`BLOCKED` always means "a person must look"; the reason is the last history entry.
| Reason | Meaning | Action |
|---|---|---|
| `policy... denied/insufficient_context` | scope, evidence or validation did not satisfy the policy | fix the policy/allowlist or evidence, then close and rescan |
| `validation_inconclusive` / `blocked` | finding not reproducible in the sandbox, or the artifact hash failed | investigate; never override |
| `execution_blocked:circuit_breaker_open` | `max_executions_per_asset` reached inside `execution_window_minutes` | find why the setting keeps reverting (drift, another controller); close when understood |
| `execution_blocked:audit_unavailable` | audit could not record; the engine refuses to act unrecorded | restore audit, rescan |
| `finding_not_resolved` | the change applied but the finding is still observed | the fix is wrong or the check is stale; do not retry blindly |
| `manual_rollback_required` / `manual_intervention:*` / `rollback_incomplete` | a regression was seen and the revert is not safe/complete | restore the asset by hand from the snapshot id in the incident, then close |
A blocked incident stays open (it deduplicates the finding so nothing loops). **Close it** (`POST
/api/v1/mesh/incidents/{id}/close`, console "Close incident") once understood; the next scan may then reopen it.

## 3. A regression after a change
The platform verifies the *observed* state after executing. New violations trigger a rollback only if the policy allows
(`auto_rollback`) and the change is reversible; the post-rollback state is checked against the baseline. If it is not
back to baseline, or a key drifted since the patch, the incident is `BLOCKED` with the snapshot id: restore manually.
A finding that returns after `VERIFIED` is caught by the observation checks (section 4) and blocks the incident.

## 4. Observation window
A `VERIFIED` incident closes only after `Policy.observation_window_minutes` with clean checks. Checks run when
`POST /api/v1/mesh/incidents/{id}/monitor` is called (console: "Run observation check"). **No scheduler ships**: with a
real connector, call it from your scheduler with an operator token, or add a periodic task to your connector service.
Without checks an incident simply stays `VERIFIED`, which is safe but never closes by itself.

## 5. Approvals
Approver identity is the authenticated token subject (`user:<subject>`; only `[A-Za-z0-9._@:+-]`, up to 128 characters,
else `403 APPROVER_IDENTITY_UNSUPPORTED`). An approval is bound to one patch hash, asset, environment and a 15-minute
window; a second approval of the same incident answers `409 INCIDENT_STATE`. The proposer is an agent identity and can
never approve.

## 6. Adding a connector (operator work; none ships)
1. Implement `art_sim.mesh.adapter.ConfigAdapter` for one system with **least-privilege credentials held by the
   adapter** (never in a prompt, rule or artifact): `environment_of`, `read`, `snapshot`, `compare_and_set` (one
   key, atomic) and `restore_key`. No generic command execution.
2. Declare rules (`Rule`: key, secure value, severity, change risk, reversibility) and the organization's `Policy`
   (allowed assets, environments, keys; breaker and observation window). `auto_max_risk` cannot exceed LOW.
3. Pass an orchestrator factory to `MeshService(store, factory, data_source, attack, attack_map)` in your
   composition root. Start with a non-production environment, run scans, review reports, and enable production assets only
   after sign-off. Add an adapter test that proves `compare_and_set` refuses a changed precondition.
4. Add the rule->technique mapping (`attack_map`) if you want ATT&CK context in reports.

## 7. Backup and recovery
`mesh_incidents` and `mesh_audit` are in the DR drill (`scripts/backup_restore_drill.sh`): row counts and RLS survive a
restore. After a restore, the first mutation re-verifies the chain end to end. Incidents are history; closed ones are
never purged by the platform (only open ones count toward the 5,000 bound).
