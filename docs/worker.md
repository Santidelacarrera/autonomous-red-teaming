# Durable simulation worker

The Phase 11 worker executes a configured Shadow scenario outside the HTTP request
path. `POST /api/v1/simulations` commits a `SimulationRun` first and then asks a
dispatcher to activate it. The durable SQLite record, not the activation message, is
the source of truth.

## Components

| Component | Responsibility |
| --- | --- |
| `SimulationDispatcher` | Accepts an internal `run_id` after the run has been committed. |
| `LocalSimulationDispatcher` | Development-only process queue and recovery scanner. Its declared scope is `PROCESS`. |
| `SimulationWorker` | Claims one run, loads an allow-listed Shadow scenario, executes the workflow, and commits a terminal outcome. |
| `SqliteOperationalStore` | Owns lifecycle compare-and-set, leases, attempt count, audit, and atomic result persistence. |
| `DurableSimulationWorkflow` | Coordinates LangGraph planning, deterministic analysis, HITL, simulated verification, and report rendering. |

The local queue is only a wake-up mechanism. Duplicate messages are expected and safe:
`acquire_execution()` uses a short `BEGIN IMMEDIATE` transaction, lifecycle checks,
and a time-bounded lease so only one worker owns an executable attempt. Terminal runs
cannot be reclaimed or resurrected.

## Execution lifecycle

```text
CREATED -> RUNNING -> SUCCEEDED
                   -> WAITING_APPROVAL -> RESUMING -> SUCCEEDED
                                      \-> RESUMING -> REJECTED
                   -> FAILED | REJECTED | CANCELLED
```

`SUCCEEDED`, `FAILED`, `REJECTED`, and `CANCELLED` are terminal. `COMPLETED` is retained
only as a legacy terminal value. The central `SimulationRunStateMachine` validates
transitions used by the operational store. Phase 12 adds durable cooperative
cancellation and fenced completion; it never terminates a worker thread from the API.

## Recovery and retry policy

At startup and on a bounded polling interval, the local dispatcher enqueues durable
`CREATED`, `RUNNING`, and `RESUMING` records. A live lease prevents concurrent work;
after lease expiry another worker can resume by the same `run_id`. Recovery is capped
by `WorkerSettings.max_recovery_attempts` and records the safe error code
`RECOVERY_ATTEMPTS_EXHAUSTED` when exhausted. There is no unbounded or blind retry.

The attack graph and remediation approval graph use the official LangGraph
`AsyncSqliteSaver`. Checkpoint state is correlated by deterministic thread IDs:
`<run_id>:attack` and `<run_id>:remediation`. The operational tables and LangGraph
checkpoint tables share one SQLite database in development, while retaining distinct
responsibilities.

## Safety and observability

- Only identifiers from the configured scenario allow-list can be dispatched.
- Every scenario validates that all assets belong to the Shadow environment.
- `ShadowGraphRepository` is read-only; all write methods fail closed.
- Unknown worker failures persist only `WORKFLOW_EXECUTION_FAILED`, never exception text.
- Stage events carry `run_id` and `trace_id`; secrets and raw untrusted payloads are not
  included.
- Counters and duration observations cover starts, waits, successes, failures, total
  duration, and workflow-stage duration.

## Deployment boundary

`LocalSimulationDispatcher` is suitable for development and single-process operation
only. Production composition rejects it and requires an externally supplied dispatcher
whose declared scope is `DISTRIBUTED`, plus independently deployed worker processes and
a server-grade operational store. `BrokerSimulationDispatcher` publishes the versioned message to the Redis Streams adapter,
and `python -m art_sim.worker.serve` is the production consumer (Helm `worker.enabled`,
compose `worker` service). Without a running worker an approved run is accepted but never
executed. The worker needs the same `ART_*` dependency environment as the API, including
`ART_BROKER_QUEUE` (which namespaces the Redis stream), `ART_OTLP_ENDPOINT`, and a writable
`ART_WORKER_CHECKPOINT_DB`; that checkpoint file is node-local, its entries for a run are
dropped as soon as the run is parked in `WAITING_APPROVAL` (or final), and resume rebuilds them
from the decision recorded in the database.

Each worker also runs a reconciler (every half visibility timeout, at most 50 runs per pass):
runs left `CREATED` (publish failed after commit) or `RESUMING` (decision committed, dispatch
failed) for longer than `ART_BROKER_VISIBILITY_SECONDS` are re-published through the normal
dispatcher. The stable message ID is the broker dedup key and lease fencing rejects any residual
duplicate, so a still-queued job is never run twice.

An approval decided after the review window (`ART_APPROVAL_TTL_SECONDS`) is refused with 410 and
the run is closed as `REJECTED` / `APPROVAL_EXPIRED`; a rejection is always recorded. See [deployment](deployment.md).
