# Production deployment contract

No deployment is executed by this repository. The target topology is:

```text
Client -> TLS/API Gateway/WAF -> FastAPI replicas -> Dispatcher -> Broker
       -> Worker replicas -> Server Operational Store
       -> Secret Manager / OIDC / Distributed Rate Limiter / SIEM / Telemetry
```

## Current implementation status

The repository ships the production composition root and concrete adapters; no deployment
is executed by it. Verified entry points:

- **API:** `python -m art_sim.api.serve` builds the fail-closed app through
  `art_sim.api.compose.build_production_app()` (PostgreSQL operational store, Redis Streams
  broker, Redis rate limiter, mounted/Vault/AWS secret providers, JSONL/SIEM audit sinks and
  an OTLP telemetry sink are under `src/art_sim/adapters/`).
- **Worker:** `python -m art_sim.worker.serve` is the production consumer of the Redis
  Streams queue. **Without at least one worker, approved runs are accepted but never
  executed.** Run it as its own Deployment/service: Helm `worker.enabled` (default `true`,
  `worker-deployment.yaml`) or the `worker` service in `docker-compose.prod.yml`.
- **Migrations:** `python scripts/run_migrations.py upgrade head` (Alembic, `migrations/`)
  runs as the schema owner before API/worker start: the Helm migration Job or the compose
  `migrate` service. The API and worker use the unprivileged application role.

Operators still provide the external services (PostgreSQL, Redis, secret manager, OIDC
tenant, SIEM, OTLP collector, TLS edge) and must pass the production capability checks. A
manifest is accepted only when it references secrets by managed identifier, pins the
application image by digest, configures all readiness probes, and contains no development
identity, SQLite operational store, process queue or in-memory limiter.

### Worker requirements

The worker reads the same `ART_*` dependency environment and secrets as the API
(`ART_ENV=production`, `ART_BROKER_*` including `ART_BROKER_QUEUE`, `ART_DATABASE_*`,
`ART_SECRET_PROVIDER`, `ART_APPROVAL_SECRET_NAME`), plus:

- `ART_BROKER_QUEUE` also namespaces the Redis keys (jobs, dead-letter and cancellation
  streams): use the same value for the API and every worker of an environment, and a
  different one when environments share a Redis.
- `ART_OTLP_ENDPOINT` (required) and optionally `ART_OTLP_HEALTH_URL` for worker telemetry.
- A writable `ART_WORKER_CHECKPOINT_DB` (default `/app/var/worker/checkpoints.sqlite3`).
  The checkpoint file is node-local; if it is lost, the approval checkpoint is rebuilt from
  the decision already recorded in the database, so nothing approved is lost.
- A separate `ART_AUDIT_PATH` per process (one writer per audit file).

The worker serves no HTTP and has no readiness probe; scale it with replicas. See
[worker](worker.md) and [distributed execution](distributed-execution.md).

## Procedure

1. **Prerequisites:** select supported Python/container runtime, regions, DNS, certificate,
   network policies, workload identities and a controlled Shadow-data source.
2. **Secrets:** create separate approval HMAC, database, broker and optional OIDC client
   values in a managed provider; grant read-only workload access and record rotation.
3. **Database:** deploy PostgreSQL, enable TLS, backups and least privilege. The shipped
   `PostgresOperationalStore` provides the row locking/CAS; create the unprivileged
   application role used by the API and workers.
4. **Broker:** deploy Redis for the Redis Streams adapter (ack/nack, visibility, DLQ, bounded
   retry) with workload authentication, and set `ART_BROKER_QUEUE`.
5. **Identity:** configure a production OIDC resource server, audience, HTTPS JWKS,
   asymmetric algorithms, role claims and trusted MFA contract.
6. **Telemetry:** inject an external OTLP/Prometheus-compatible sink with redaction,
   bounded cardinality, export timeout and alerts.
7. **Audit:** inject a durable append-only SIEM/event-stream sink with access controls,
   clock synchronization and configured retention/archive.
8. **Rate limiting:** supply atomic distributed enforcement and edge/WAF limits for IP,
   user, create, approval, cancellation and admin endpoints.
9. **API gateway:** terminate TLS, configure WAF/request/connection/time limits, preserve
   request IDs, and trust only the configured proxy hop count.
10. **Workers:** deploy `python -m art_sim.worker.serve` independently (Helm
    `worker.enabled`, compose `worker`) with no cloud/Kubernetes mutation credentials;
    configure graceful drain, lease/heartbeat, broker visibility and replicas.
11. **Migrations:** back up first, apply reviewed forward migrations once, then verify the
    schema and adapter capability before replicas become ready.
12. **Health:** use `/health` only for process liveness and `/readiness` for database,
    broker, secrets, identity, limiter, audit and telemetry traffic gating.
13. **Rollback:** stop new dispatch, drain workers, restore a compatible application
    version; restore schema/data only from a verified backup when forward compatibility
    is impossible. Never edit lifecycle rows manually.
14. **Graceful shutdown:** remove readiness, stop accepting work, drain API/broker
    publishes, persist checkpoints, release leases, flush audit/telemetry and close pools.
15. **Backup:** include database/checkpoints/results and external audit configuration;
    exclude secret values from application backups and test restores routinely.
16. **Disaster recovery:** follow [disaster recovery](disaster-recovery.md), with measured
    operator-defined RPO/RTO before production approval.

## Release and rollback gate

Promotion requires a successful hosted workflow tied to the candidate commit, retained
source/image SBOMs, passing dependency and image scans, a verified GitHub artifact
attestation, reviewed migrations, and an isolated restore rehearsal. Rollback must use a
previously attested image digest whose schema compatibility was established before the
migration. No CI workflow in this repository deploys or rolls back production resources.

## Container and edge

Build with `docker build --no-cache-filter runtime -t art-sim:<immutable-version> .`. Run as UID/GID 10001 with a
read-only root filesystem, `/tmp` tmpfs and only the required data mount. Never bake
`.env` or credentials. The shipped `art_sim.api.main` is development-only and deliberately
rejects `ART_ENV=production`; production runs `python -m art_sim.api.serve` (API) and
`python -m art_sim.worker.serve` (worker) from the same image.

### Operator console

The console (`frontend/`) is a static bundle with its own image, `Dockerfile.console` (Node build, then
Caddy). It is deliberately **not** part of the API image, and it is **same-origin with the API**: one
host serves the bundle and routes `/api/*` and `/health` to the API (`/readiness` stays a 404 at the
edge), so the console needs no CORS. CI builds it as a smoke test only; no pipeline here publishes or
deploys it, so you build it with your own identity provider's values. The `VITE_OIDC_*` build args are
**public** (compiled into the JavaScript; never pass a secret) and describe the console's public PKCE client:

```bash
docker build --no-cache-filter runtime -f Dockerfile.console -t <registry>/art-sim-console:<immutable-version>   --build-arg VITE_OIDC_ISSUER=https://idp.example.com/realms/art   --build-arg VITE_OIDC_CLIENT_ID=art-sim-console   --build-arg VITE_OIDC_REDIRECT_URI=https://art-sim.example.com/ .   # + optional VITE_OIDC_SCOPE, VITE_OIDC_STEP_UP_ACR, VITE_OIDC_AUDIENCE (Auth0)
```

* **docker compose:** `deploy/edge/docker-compose.edge.yml` builds that image as the `edge` service
  (TLS via Caddy, `deploy/edge/Caddyfile`): `ART_PUBLIC_HOSTNAME=... VITE_OIDC_ISSUER=... VITE_OIDC_CLIENT_ID=...
  docker compose -f docker-compose.prod.yml -f deploy/edge/docker-compose.edge.yml up -d --build`.
* **Helm:** push the image, then `--set ingress.enabled=true --set console.enabled=true --set
  console.image.repository=<registry>/art-sim-console --set console.image.digest=sha256:...`
  (`console.enabled` is off by default and refuses to render without the Ingress or an image). The Ingress
  sends `/api` and `/health` to the API Service and everything else to the console Deployment, which serves
  the bundle with `deploy/edge/Caddyfile.static` under a read-only root filesystem and a deny-all-egress
  NetworkPolicy. `ART_CORS_ALLOWED_ORIGINS` must still be a non-empty HTTPS list (production refuses an
  empty one); name the console's own origin.
* Register the console's redirect URI at the identity provider before first use
  ([go-live checklist](go-live-checklist.md), items 25-26).

Custom egress ports (a non-default database, Redis or Vault port) are allowed with
`networkPolicy.extraEgressPorts` (`[{port: 8200, protocol: TCP}]`), applied to the API, worker and Job policies.
