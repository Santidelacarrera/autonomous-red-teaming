# Distributed production execution

Phase 12 defines a provider-neutral distributed execution boundary. The shipped production
pairing is Redis Streams plus the worker entrypoint `python -m art_sim.worker.serve`
(`art_sim/worker/serve.py`), deployed by the Helm chart as the `<release>-worker` Deployment
(`worker.enabled`, default `true`).

```text
FastAPI -> application service -> SimulationDispatcher
                                      |
                                      v
                              BrokerTransport port
                                      |
                              external broker/worker
                                      |
                                      v
                              SimulationWorker.run_job
                                      |
                         server-grade OperationalStore
```

`BrokerSimulationDispatcher` publishes a strict `SimulationJobV1` through an injected
`BrokerTransport`. The shipped adapter is Redis Streams
(`art_sim.adapters.redis_streams_broker`, keys namespaced by `ART_BROKER_QUEUE`); another
broker can be added behind the same ports without changing application or domain code.
The production consumer is `python -m art_sim.worker.serve`; without it approved runs are
accepted but never executed.

The worker receives the serialized job, validates it, and invokes
`SimulationWorker.run_serialized()`. `BrokerJobConsumer` and `BrokerJobDelivery` define
receive, acknowledge, retry, and dead-letter settlement. `art_sim.worker.serve` runs one job
at a time per process (scale with replicas): terminal, NOT_CLAIMED and INVALID_JOB results are
acknowledged; any failure (store or broker outage, unexpected error) is left pending for
redelivery and dead-lettered after `ART_BROKER_MAX_DELIVERY_ATTEMPTS`. The lease is shorter
than the broker visibility timeout, so a redelivered job always finds the dead owner's lease
expired. LangGraph checkpoints are node-local SQLite (`ART_WORKER_CHECKPOINT_DB`) and are
discarded once a run waits for approval: a resumed run (on any node) restarts from its
deterministic beginning. The database must be reached directly or through a *session* pooler
(port 5432): a transaction-mode pooler (port 6543 / `pgbouncer=true`) is refused at startup.
The retention job reads the dead-letter stream under the same `ART_BROKER_QUEUE` namespace.

## Delivery and ownership

Broker delivery is at-least-once. The stable message ID is derived from run, workflow,
contract version, and attempt, and is used as the broker deduplication key. Duplicate
delivery remains safe even without broker deduplication because the operational store
allows at most one active lease and fencing generation per run.

This is not exactly-once message delivery. It is idempotent logical execution with an
atomic immutable result publication boundary.

## Deployment modes

- Development: `LocalSimulationDispatcher`, in-process queue, SQLite, one process.
- Single node: local dispatcher plus durable SQLite recovery; not multi-replica safe.
- Production architecture: distributed dispatcher, external consumers, server-grade
  store, external secrets, durable audit, and external telemetry.

Production composition rejects process-local dispatchers and single-node stores.
