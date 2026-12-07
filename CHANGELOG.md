# Changelog

All notable changes to this project are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project aims to follow
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Customer pilot preparation and acceptance

- Runtime image builds refresh distribution patches instead of reusing stale upgrade
  layers; the API enforces the reviewed OpenSSL 3.5.10 Debian security floor.

- Added private no-overwrite onboarding bundles from validated operator plans, without
  mutating production configuration or inventing prices.
- Added opt-in Stripe test Checkout, stable idempotency and exact-body webhook signature
  verification; live keys and entitlement changes remain disabled.
- Added an offline acceptance evaluator bound to revision, target, freshness and artifact
  hashes, with strict customer evidence contracts and explicit missing-evidence results.
- The private OTLP collector now exposes Prometheus metrics and HTTP health; initial
  operational alert rules are supplied. Health probes avoid proxies, redirects and bodies.
- All three operator entrypoints ship in the runtime image.

### Ten additional MVP review passes

- Exposure reports and private cost scenarios reset when their API context changes;
  obsolete async responses cannot populate a replacement context.
- Collector resume state rejects ambiguous JSON without overwriting confirmed cursors.
- Operator billing files use bounded reads and reject duplicate keys, coerced identity
  fields and ambiguous tier structures.
- Deployment HSTS checks reject malformed quoting, valued includeSubDomains and
  multiple header fields while retaining valid quoted max-age and preload.
- Scope and remaining gaps are recorded in `docs/mvp-review-ten-more-2026-12-07.md`.

### MVP import context and deployment checks

- Inventory import clears drafts, previews, receipts and pending state when its API
  context changes; obsolete responses cannot authorize a subsequent import.
- The deployment checker rejects duplicate CSP/HSTS directives rather than accepting
  contradictory policies as safe.
- Follow-up scope, local checks and the explicitly authorized delivery without hosted
  CI are recorded in `docs/mvp-followup-2026-12-07.md`.

### Ten-pass MVP review

- Verification candidates are context-filtered before their limit; incomplete or
  misbound detection evidence cannot authorize incident resolution or closure.
- API paths reject namespace escapes; 401 clears authentication before reading error
  bodies, and malformed responses use safe typed errors.
- Export state follows the active case/session and ignores obsolete downloads.
- SARIF validation rejects duplicate JSON fields and nonfinite numbers.
- Ten review passes and remaining deployment/product gaps are recorded in
  `docs/mvp-ten-pass-review.md`.

### MVP operator continuity and evidence review

- Incident closure rechecks retained verification under the tenant lock; later or
  ambiguous contradictory evidence blocks closure. Resolved cases can renew a later
  attributable verification with the existing MFA and version checks.
- Incident links retain only their UUID and restore the selected case after reload or
  MFA; filtered pagination recovers when the last result disappears.
- OIDC JWT expiry clears local identity/permissions, including on window resume;
  callbacks from an older credential cannot expire its verified replacement.
- The current go-live checklist separates customer setup, product gaps and commercial
  validation; historical instructions remain archived with their original scope.
- The Caddy build selects the reviewed upstream certificates JOSE migration and released
  crypto 0.92.1/JOSE v4.1.9, preserving standard modules and existing security pins.
- Dependabot now includes the console Go module and indirect dependencies, with grouped
  minor/patch proposals and a bounded queue; updates retain review and CI requirements.

### MVP pilot acceptance

- Added asset-filtered finding selection in the console and tenant-scoped SQL pages;
  vulnerability intake now reads only its referenced findings instead of the full inventory.
- Added real-browser acceptance with an isolated development API; corrected mobile navigation
  reachability, session-header overflow and refresh/incident admission races exposed by the
  browser journey. Operations retries one transiently refused GET with a bounded server hint;
  mutations are never automatically repeated.
- Added a disposable production-composition pilot with generated OTP factors, two API replicas,
  a real worker and collector, evidence export and shared logout revocation checks.
- Fixed a broker replay race that could consume a future attempt before approval and suppress
  the valid resume. Live-lease dispatches retain their attempt; decided approval phases have
  separate deduplication identities. Continuous-consumer regressions cover both Redis adapters.
- Idle consumers now yield to sibling tasks; failed pilot receipts expose only fixed lifecycle
  counters and database-error categories, excluding raw logs and exception messages.
- Browser receipts now use verified file handles and a separate exclusive, owner-only
  sanitized output; raw reports are never uploaded, including sanitizer failures.
- CodeQL now fails CI when any SARIF finding remains; a completed analysis alone cannot
  pass the gate. Rehearsal credentials use owner-only files and separate read-only volumes.
- Separated rehearsal app/owner secrets, isolated cleanup by run ownership, supplied the
  missing production Compose MFA claim contract and shipped operator CLIs in the image.
- Added an explicit GET-only deployment checker and updated Go OpenTelemetry/crypto pins
  for three existing advisories; unpatched go-jose/v3 notices remain documented.

### MVP operational workflow (2026-12-04)

- Guided first use, structured observation preparation and explicit submission, retained
  evidence selection and session-bound async state in the console.
- Export collector with validate-only default, verified collector identity, HTTPS,
  bounded retries and atomic checkpoints that preserve event IDs after lost acknowledgements.
- Conservative tenant evidence archives, separate operator maintenance role, immutable
  replay bindings, append-only receipts and bounded live storage (migration 0011).
- Offline configuration preflight, compatible Kubernetes projected-secret rotation,
  isolated recovery drill cleanup and dynamic schema/RLS verification.
- Twenty scoped review cycles and deployment limitations recorded in
  `docs/mvp-20-cycle-review.md`; no claims of production acceptance or profitability.

### Three-pass operational hardening

- Security intake, incident updates and playbooks now apply the shared audit availability
  gate before mutation and retain truthful outcomes if completion auditing fails after commit.
- Incident resolution rejects stale verification when a later matching negative observation
  exists, including observations that did not emit a new detection during the cooldown.
- Integrated upstream PR #54 without discarding its authorization and audit protections.
- PostgreSQL security-operation pages, totals and case reads now use tenant-scoped SQL
  instead of loading the entire tenant snapshot. Page totals and rows share one snapshot.
- Added complete per-incident evidence archives with exact-content SHA-256, explicit source
  qualifications, audited/rate-limited downloads and an offline context/integrity verifier.
  The console checks integrity and case identity before download and discards late responses.
- Fixed Scorecard's private-repository checkout permission and added pull-request validation.
  CI/CodeQL/Scorecard cancel obsolete runs on the same reference; final-head checks still gate merge.
- Unexpected completion-audit errors preserve committed outcomes while emitting the failure
  metric and diagnostic; pre-mutation audit outages remain fail-closed.

### Round 10 (2026-12-03)
One high-severity finding (CI) and four medium ones fixed, plus low-severity fixes.
- **CI gate could not fail (high)**: the "fails if database/Redis tests were silently skipped" step piped into `tee`
  under `bash -e` without `pipefail`, so a skipped RLS/broker/OIDC suite still passed. `ci.yml` now defaults to the
  named `bash` shell (`-eo pipefail`). The `container` job also waits for `unit-py313` and `secret-scan`, so an
  image is never published from a commit whose 3.13 tests or secret scan failed.
- **Audit outage (medium)**: the security audit event was written after the change was committed, so a broken
  audit sink turned a created/charged run (or an applied mesh action) into a 503 and a keyless retry created and
  billed a second run. Mutations now probe the audit sink first (outage: 503, nothing written) and a post-commit
  append failure is logged and counted (`audit_append_failed_total`) without hiding the real result.
- **Remediation pre-approval overclaim (medium)**: the generated artifact kind came from the plan's actions while
  the verifier removed the planner's edge, so a DNS-only NetworkPolicy could be RECOMMENDED for a container-escape
  edge. Pre-approval now requires the artifact to address the remediated relationship (else BLOCKED); the
  planner prefers an edge a generated artifact can block. The lab demo's blast radius after remediation is now
  90% -> 70% (was 50%); digests re-pinned.
- **Go-live checklist (medium)**: item 2's evidence (`art_sim.bas --postgres-dsn` on the managed database) could not
  run (loopback-only) and must never run there; replaced by a read-only app-role RLS check. Item 1 no longer claims
  the Keycloak suite can run against an operator tenant.
- **Low**: token revocation TTL covers `2 x clock skew`; audit subject/issuer redaction keeps ids like
  `secretariat@corp.com`; inactive subscriptions preview no charge; tiered plans reject an ignored annual discount;
  choke-point ranking treats partly unknown cost as unknown, not free; mesh monitoring no longer blocks a verified
  fix when an unrelated rule drifts; the console gates every detail tab by permission and shows `QUOTA_EXCEEDED`
  as such; `.dockerignore` excludes `deploy/secrets`; README/compliance/readiness docs aligned with the code.

### Integrated security operations (2026-12-03)

- Added bounded, authenticated telemetry intake linked to existing tenant assets, with immutable
  event hashes, collector identities derived from verified credentials, and atomic replay handling.
- Added three versioned rules for repeated authentication failures, reported insecure configuration
  and critical inventory findings. Detections retain supporting events and do not assert compromise.
- Added incident assignment, timelines, version compare-and-set, guarded transitions and source-bound
  post-change verification. Configured MFA gates resolution/closure; referenced assets cannot be deleted.
- Added two governed investigation playbooks using the existing inventory, priorities and optional
  entitlement-gated attack-path engines. Results include snapshot fingerprints, partial/unknown
  evidence and typed steps; no infrastructure changes or external model calls occur.
- Added PostgreSQL migration `0010_security_detection`, forced tenant RLS, append-only evidence
  policies, transactional per-tenant locking, incident CAS and production readiness integration.
  Reapply the application-role provisioning script after migrating to grant the new table privileges.
- Inventory reuses the explicitly bound detection transaction during intake/guarded deletion,
  preventing nested pool acquisition deadlocks; real PostgreSQL tests cover a one-connection pool
  and reject borrowing across tenants or tasks.
- Added Security operations navigation, real tenant metrics, paginated incidents, evidence review,
  explicit intake and governed updates; conflicts reload state without automatically repeating writes.
- Mesh automatic execution now defaults to disabled (`allow_automatic_execution: false`); existing
  deployments must explicitly opt into policy-governed LOW execution. The synthetic lab opts in.
  Future-dated validation is refused; local bus lifetimes, hops, queues, replay IDs and history are bounded.
- Added API, detection, PostgreSQL isolation/concurrency and console regression tests. See
  `docs/enterprise-cycle-2026-12-03.md` for execution evidence and remaining production/product gaps.

### Professional and commercial usability (2026-12-03)

- Console inventory import with read-only preview, reference/asset-cap checks, stable normalized IDs and explicit commit.
- Tenant-wide simulation aggregates in SQLite/PostgreSQL and the dashboard, independent of pagination. Risk comparisons
  include only paired, successfully verified terminal simulations; missing evidence stays unknown and regressions stay negative.
- Bounded inventory analysis admission before snapshot reads: two jobs per instance, one per tenant, slots retained until
  the actual work finishes after a timeout/disconnect; overload returns `503 ANALYSIS_BUSY` with `Retry-After`.
- Reject ambiguous HTTP framing/identity headers and malformed or oversized Content-Length without unsafe integer conversion.
  Unexpected API failures return safe correlated envelopes and security headers, with an error counter and redacted diagnostics.
- API client handles all standard Headers forms, fixes session credential precedence, disallows non-API destinations,
  rejects redirects, omits cookies, propagates caller cancellation and exposes bounded retry guidance.
- Future subscriptions cannot enable features early. New administrator-only unit-economics scenarios calculate contribution,
  break-even, target-margin pricing, CAC/churn-conditioned LTV and run-cost sensitivity using validated decimal inputs.
- Added a sourced commercial assessment that separates implemented features, production verification and unproven profitability.
- Removed the obsolete CPython CVE-2026-82049 image-scan exception after checking the upstream 3.13 backport;
  the vulnerability is subject to the ordinary image gate again.
- Rebuilt Caddy 2.11.9 with checksum-locked `compress v1.20.2` and `x/net v0.62.0` to fix the two waived Go
  advisories. The digest-pinned build verifies modules and compiles offline; the image policy now has no advisory
  exceptions. Verified local TLS, authenticated reverse proxying and the create/review/approve/verify lifecycle.

### Round 9 (2026-12-03)
No high-severity findings this round; twelve medium ones fixed.
- **Helm with AWS Secrets Manager / Vault (pods never started)**: every pod mounted the `art-sim-secrets` Kubernetes
  Secret unconditionally, so with `ART_SECRET_PROVIDER=aws_secrets_manager`/`hashicorp_vault` and no such Secret all
  pods (including the pre-install migration Job) stayed in `ContainerCreating`. The volume and mount now render
  only for the `mounted` provider. The migration Job projects only the schema-owner DSN item (it could read the
  approval signing key, the app DSN and the broker credential).
- **Console Auth0 build**: `Dockerfile.console` and the edge compose dropped `VITE_OIDC_AUDIENCE`, so a console
  built per the docs got tokens for the wrong audience (401 on every call). It is now a declared build arg; a test
  checks every `VITE_OIDC_*` the console reads is passed through.
- **Exposure overclaim**: "Fully isolates" (and the avoided-loss figure built on it) could be claimed on a complete
  enumeration when the target was still reachable through another protected target (`E→T1→X→T2`). Isolation is
  now confirmed by reachability whenever such a hidden path exists or the search was truncated. The console shows
  "Exposure unknown" instead of "no route" when the route search bound was hit before any route was found.
- **Worker**: a database blip while loading the run before the claim acked the job as `INVALID_JOB`, stalling the
  run until the broker dedup key expired (up to 1 h); the delivery is now retried.
- **API**: an approval reason with control characters (NUL broke the `jsonb` generated column: a false 503) is a 422.
  The BAS case `INJ-REASON` accepts 404 or 422; the campaign fingerprint was re-pinned.
- **BAS**: with `--only`, a partially run scenario whose subset was all blocked is `NOT_RUN`, not `HELD`.
- **Supply chain**: the image and the release wheel build with a hash-locked `requirements-build.lock`
  (hatchling) and `--no-build-isolation`; Keycloak, Vault, the OTel collector and the DR drill's PostgreSQL are
  pinned by digest; `fix-npm-audit.yml` no longer leaves the write token on disk while `npm update` runs
  (`--ignore-scripts`, token only in the push step).
- **DR drill**: it pins `ART_MIGRATION_DATABASE_DSN` to its disposable container, so a shell with the production
  owner DSN exported can no longer migrate production.

### Round 8 (2026-12-03)
- **Secrets (owner DSN leaked to every pod)**: Helm API/worker/retention pods project only the secret files they
  read (`items:`); only the migration Job sees `ART_DATABASE_MIGRATION_DSN`. Compose now splits
  `deploy/secrets/app/` (api, worker) from `deploy/secrets/owner/` (migrate only): **existing compose setups must
  move their files** (go-live item 30).
- **Console image could not start under Helm**: the Caddy binary carried `cap_net_bind_service=+ep`, so with uid
  10001 + drop ALL + no-new-privileges `exec` failed. The capability is removed, the image runs as 10001 (base
  bumped to `caddy:2.11-alpine`, digest-pinned) and the compose edge binds 80/443 through the
  `ip_unprivileged_port_start` sysctl. CI smoke-runs the console with the chart's security settings and scans it
  with Grype (two upstream Caddy Go-module advisories ignored with review, go-live item 31).
- **Runs no longer strand**: the reconciler re-dispatches RUNNING runs whose lease expired (dead-lettered while the
  database was down) and closes WAITING_APPROVAL runs past the review window as `REJECTED`/`APPROVAL_EXPIRED`
  (bounded, SKIP LOCKED). Redis publish is one Lua script (a failed XADD can no longer leave a dedup key that
  blocks re-dispatch for an hour). Ending a lease bumps the fencing token, so a late heartbeat cannot revive it.
- **Billing/idempotency**: a broker failure after the run committed answers 202 (the reconciler publishes it)
  instead of a 503 that made clients create and pay for a second run. Migration `0009` keeps `api_idempotency`
  rows as tombstones after retention: replaying a purged key is a 409, not a free run. A replayed create is
  audited once.
- **Mesh**: the regression check compares against the asset's state right before the change, so drift on another
  rule while an incident awaits approval no longer rolls back a correct fix; a rollback that ends BLOCKED is
  counted as rolled back in the report; Auth0-style subjects (`auth0|…`) can approve.
- **Exposure**: routes pruned by the hop bound mark the analysis truncated; with no route found the exposure is
  unknown (`attack_path` in `missing_factors`, not a measured 0), and "fully isolates" is confirmed by
  reachability on the graph without the candidate.
- **API/scale**: `list_runs` filters on the indexed `organization_id` column and inventory reads carry an explicit
  tenant `WHERE`; `/inventory/graph` has the `analysis` rate limit; a whitespace-padded approval reason is a 422;
  an absurd `auth_time` is a 401, not a 500; readiness treats telemetry as optional (degraded, still 200) and the
  probe timeout (8 s) exceeds the per-check timeout.
- **Console**: optional `VITE_OIDC_AUDIENCE` (Auth0), session-expiry warning, approval rationale kept per run across
  a re-login (never the token), no permanent false MFA banner, a risk error no longer hides the audit timeline.
  The dev realm has a PKCE console client; docs list the claims the console token needs and a 30–60 min lifetime.
- **Deploy/CI**: the chart refuses a ReadWriteOnce audit claim while the worker or retention runs; without the
  console the Ingress exposes only `/api` and `/health`; unit tests also run on Python 3.13 (the runtime);
  service/tool images pinned by digest; the DR drill installs only from the lock.

### Round 7 (2026-12-03)
- **Console sign-in (was impossible in production)**: a browser Authorization Code + PKCE adapter
  (`frontend/src/auth/oidc.ts`, WebCrypto, no new dependency) configured by `VITE_OIDC_ISSUER` /
  `VITE_OIDC_CLIENT_ID` (+ optional scope, redirect URI, `VITE_OIDC_STEP_UP_ACR`): exact issuer match, HTTPS
  endpoints, single-use state/nonce/verifier, access token in memory only. `MFA_REQUIRED` offers a step-up sign-in
  (`max_age=0`, `acr_values`). The build CSP `connect-src` now includes the issuer and API origins.
- **Console delivery (nothing deployed it)**: `Dockerfile.console` (Caddy, non-root) and a same-origin edge that
  serves the bundle and proxies `/api/*` and `/health` (`/readiness` stays 404); optional Helm `console` component
  routed by the ingress. CI builds the console as a smoke test.
- **Approvals**: a rejection after the review window is recorded (a human can always reject); a late approval
  answers 410 and closes the run `REJECTED` / `APPROVAL_EXPIRED` in the same transaction, so it is purged instead
  of stranded in `waiting_approval`. 409s now carry `APPROVAL_STATE_CONFLICT`, `APPROVAL_BLOCKED` or
  `CANCELLATION_NOT_CONFIGURED`. The console ignores poll responses that predate a decision.
- **Worker/broker**: a reconciler in `art_sim.worker.serve` re-dispatches CREATED/RESUMING runs older than the
  visibility timeout (publish failed after commit), through the deduplicated dispatch path, 50 per pass.
  Checkpoints are dropped once a run waits for approval. The retention job purges `ART_BROKER_QUEUE`'s
  dead-letter stream (it purged the default `art-sim` one) and pages until empty; the cancellations stream is
  capped (`MAXLEN ~ 10000`).
- **PostgreSQL**: the mesh lock is a transaction-scoped advisory lock on one connection (it held one pooled
  connection while taking more: pool exhaustion, and unsafe behind poolers), and an action that fails inside it
  still commits the interrupted incidents and audit envelopes it recorded; a transaction-mode pooler DSN
  (port 6543 / `pgbouncer=true`) is refused at startup.
- **Security**: the BAS loopback guard refuses multi-host DSNs (`localhost,db.prod:5432`) and `host`/`hostaddr`/
  `port` query overrides, which asyncpg would have followed to a remote database. The audit sink recovers its
  chain head from the end of the file (a large file no longer OOM-loops a restarting pod) and audits
  `AUTHENTICATION_SUCCESS` once per token per hour instead of on every request.
- **Inventory**: the summary uses count queries, the import pre-check counts only the bundle's existing ids and
  the snapshot is parsed off the event loop (a full inventory no longer stalls the replica).
- **Smaller fixes**: run list `offset`/`limit` bounded (422, not a false 503); an unavailable attack-path factor is
  listed in `missing_factors` instead of scored 0; billing tier `up_to` must be an integer; a mesh adapter error
  mid-patch restores the applied keys and is recorded as FAILED.
- **Deploy/CI**: the migration Job receives `AWS_REGION`/`AWS_DEFAULT_REGION`/`VAULT_ADDR`/`VAULT_KV_MOUNT`;
  `networkPolicy.extraEgressPorts`; images are pushed only from `main`/tags after `validate`, with an import
  smoke test; the Supabase and rehearsal overlays cover the worker; Scorecard SARIF upload skipped while private.

### Round 6 (2026-12-02)
- **Worker recovery**: an approved run whose pod-local LangGraph checkpoint is gone (pod restart, other replica) is
  rebuilt from the decision already recorded by the store's compare-and-set instead of failing
  `APPROVAL_STATE_INVALID`; checkpoints are deleted once a run is final (the 128Mi `emptyDir` no longer fills up).
  On the last delivery the worker ends the run FAILED (`MAX_DELIVERY_ATTEMPTS`) before dead-lettering, instead of
  leaving it RUNNING forever. A lease lost after a successful claim is `LEASE_LOST` (retried, never acknowledged).
  The recovery-attempt budget restarts after the approval wait (`attempt_base`), so an approved run is not failed
  `MAX_ATTEMPTS_EXCEEDED` before it runs; fencing tokens and message ids stay monotonic.
- **Broker**: `ART_BROKER_QUEUE` now namespaces the Redis streams on both the API publisher and the worker (before,
  every environment sharing one Redis used `art-sim:*` and consumed the others' jobs). A queue name outside
  `[A-Za-z0-9_:.-]{1,64}` is refused at startup.
- **API**: `/readiness` is cached for 5 s with one in-flight probe (and returns 404 at the Caddy edge); the
  per-address authentication bucket is spent only by failed/revoked tokens (valid users behind one NAT no longer
  lock each other out; `peek` added to the in-memory and Redis limiters); a 429 flood writes at most one audit
  event per bucket and window; MFA refusals return `403 MFA_REQUIRED`.
- **OIDC**: the configured issuer keeps its trailing slash (Auth0-style `iss` values authenticated as 401 before);
  a failed JWKS refresh is remembered for 5 s so queued requests fail fast instead of each retrying for ~15 s.
- **Inventory/exposure**: organizations above 1,000 assets / 5,000 relationships no longer get a 500 on
  `/inventory/exposure` and `/inventory/priorities`; exposure uses one multi-source BFS and Dijkstra instead of one
  per entry×target pair, critical paths are skipped above the work budget, and the budget counts V×(V+E).
- **Console**: `MFA_REQUIRED` and other curated 403 codes are shown; approve buttons note when step-up sign-in is
  needed. **Deploy/docs**: worker `terminationGracePeriodSeconds: 45`, compose worker healthcheck disabled (no
  HTTP port); `docs/deployment.md`, `docs/worker.md`, `docs/distributed-execution.md` and README describe the real
  entry points (`python -m art_sim.worker.serve`) instead of claiming no broker exists.

### Round 5 (2026-12-02)
- **Worker (new)**: `python -m art_sim.worker.serve` is the production consumer for the Redis Streams queue (before
  it, an approved run was accepted but never executed). One job per process; failures stay pending for redelivery
  and dead-letter after `ART_BROKER_MAX_DELIVERY_ATTEMPTS`; the lease is shorter than the visibility timeout so a
  redelivery always reclaims a dead owner's lease. A store/broker outage during a run is re-raised (run stays
  RUNNING, lease expires) instead of being recorded as a failure, and a redelivered attempt-N job may reclaim the
  expired lease (the store refused it before).
- **Helm**: new `<release>-worker` Deployment (`worker.enabled`, default `true`) with its own NetworkPolicy and
  selector labels; `extraEnv` and `serviceAccount.annotations` (IRSA); the image now defaults to
  `ghcr.io/santidelacarrera/autonomous-red-teaming` and **requires** `image.digest` or `image.tag` (no guessed
  tag); API egress allows the collector health port 13133. The runtime image now carries the `aws` (boto3) and
  `vault` (hvac) secret-provider extras.
- **Billing**: the plan asset cap is re-enforced inside the inventory write (advisory lock per organization), so
  concurrent imports cannot overshoot it; an over-quota organization is refused BEFORE the exposure analysis runs,
  and the analysis is metered once per billing period (a replay of an already charged analysis stays free).
- **Idempotency**: concurrent creates with the same `Idempotency-Key` are serialized with an advisory lock (the
  loser replays the winner's run instead of racing the insert).
- **Approvals**: retrying a decision whose dispatch failed (broker outage) re-dispatches the run instead of a 409
  that never clears (same actor and reason only); a mesh approval refused by the orchestrator (wrong artifact
  hash) is audited as denied, not succeeded.
- **API**: `X-Request-ID` must be ASCII; worker correlation ids are validated.
- **Exposure/remediation**: a route search that exhausts its step budget before finding any route reports exposure
  as unknown (`skipped: ["routes"]`) instead of "no route"; remediation verification follows paths up to 32 hops
  and never reports VERIFIED while a longer bypass still reaches the crown jewel.
- **Audit sink**: tenant-filtered reads scan the log backwards in blocks (bounded to the last 64 MiB) instead of
  loading the whole file.
- **Console**: the Risk tab is hidden (and not fetched) without `risk:read`; reject is enabled whenever a reason is
  given (approval still requires the recommended pre-approval); curated API error messages and codes are shown.

### Round 4 (2026-12-02)
- **Approvals**: a reviewer can now reject a run whose automated pre-approval is BLOCKED or whose review package is
  not ready (only approval is gated); the rejection and reason are recorded.
- **Compliance**: the production app wires `ART_COMPLIANCE_EVIDENCE_ROOT` (it previously answered 409 regardless);
  a warning is logged when it is unset.
- **Tenancy/audit**: `/security/status` returns process metrics only to the platform organization; refused mesh
  operations (out of scope, unsupported approver) are audited as `AUTHORIZATION_DENIED`; a JWKS outage answers
  503 `DEPENDENCY_UNAVAILABLE` instead of 401 and no longer floods the log with authentication failures.
- **Inventory/billing**: duplicate relationships in one bundle are a 422 (were a retry-forever 503); the monitored
  asset count is read from the shared store, so every replica shows the same invoice preview.
- **Mesh**: `/mesh/audit` and `/mesh/report` read only the last N envelopes; `intact` comes from the incrementally
  verified head (same 15-minute full-verify bound mutations already use).
- **API config**: `ART_MAX_REQUEST_BYTES` now drives the streamed body cap; the unused `ART_REQUEST_TIMEOUT_SECONDS`
  was removed. `docs/api.md` documents the streaming cap and the `/review` route.
- **Retention**: the job resolves the broker URL from `ART_BROKER_CREDENTIAL_SECRET_NAME` (or a pre-resolved
  `ART_BROKER_URL`) instead of the credential-less endpoint, and purges dead letters last so a broker failure can no
  longer block the database purge; purges run in 1000-row batches so a large backlog completes.
- **Redis**: every client has connect/socket timeouts (5 s; the consumer adds its block time), so a black-holed Redis
  answers 503 instead of hanging requests; stalled-message reclaim keeps its `XAUTOCLAIM` cursor.
- **Migration 0008**: an index left INVALID by an interrupted `CREATE INDEX CONCURRENTLY` is dropped and rebuilt.
- **Helm**: `secrets.databaseMigrationDsnSecretName` is required (default `ART_DATABASE_MIGRATION_DSN`); the app-role
  DSN cannot run migrations once `app-role.sql` is applied. Installs that set it to empty must set a name.
- **Audit sink**: reading recent events no longer blocks appends.
- **Console**: skipped exposure analyses are labelled instead of shown as "no risk"; analysis calls wait 30 s
  (server budget 20 s); polling retries 502/503/504; a failed logout still ends the IdP session and says the token
  stays valid until expiry; result tabs refetch when a run finishes; approve/reject cannot double-submit; the
  dashboard ignores the list filter; a page render error no longer signs the user out.

### Round 3 (2026-12-02)
- **Console**: navigating between runs remounts the detail page, so a late response for run A can no longer be shown
  (or approved) under run B; the run list ignores stale responses and fetches once per page change; a retried
  create reuses its `Idempotency-Key` (no duplicate batches); invalid timestamps render as "—" and an error boundary
  keeps one bad value from blanking the app; WCAG AA contrast, `role="group"` graph, non-colour crown-jewel marker.
- **API**: request bodies are capped at 64 KB while streaming (chunked bodies used to bypass the `Content-Length`
  check; Caddy enforces the same cap); every rate-limit key includes the organization; compliance evidence is read
  from `ART_COMPLIANCE_EVIDENCE_ROOT` and the report is unavailable (not "all missing") without it, and a missing
  test result is a gap instead of evidence.
- **Exposure**: route enumeration has a step budget, betweenness/communities/ranking are skipped above explicit
  work thresholds and reported as `skipped`, and the tenant analysis has a 20 s deadline, so a dense inventory can
  no longer exhaust the thread pool. Small graphs are unchanged.
- **Retention**: runs are purged only once their results/checkpoints are also out of their windows; a failure
  mid-purge is audited as `failed` with what was deleted; `--execute` refuses to run without an audit sink, and the
  Helm CronJob now has one.
- **Audit chain**: a bare (unchained) line after the chain began, or a log with no chained event, fails
  verification (`--allow-legacy` for genuinely pre-chain files).
- **Data**: migration `0008` adds the `audit_events(run_id, sequence)`, `api_idempotency(run_id)` and
  `inventory_relationships(organization_id, target_asset_id)` indexes (`CONCURRENTLY`); the app role can no longer
  write `alembic_version`; the DR drill compares per-table content checksums and the recovered schema head.
- **Helm**: Job/CronJob pods no longer match the API selector (they skewed the PDB and HPA) and have their own
  egress-only NetworkPolicy.
- **Correctness**: billing periods are computed on the anchor's calendar (non-UTC anchors were off by a period near
  month ends; a 31st anchor no longer crashes in February); empty/below-floor KEV or EPSS downloads are rejected
  instead of replacing good data; FinOps cost splits use largest remainder (never negative).

### Security
- **Atomic simulation quota**: new runs are admitted through the durable ledger (`consume` with a deterministic
  per-item event id) before anything is created, so concurrent requests at limit-1 admit exactly one; an
  idempotent replay at full quota returns the original run instead of `402` and is never metered again.
- **Mesh verification fails closed**: a remediated rule whose key is missing from the live config is never
  `VERIFIED` (was verified on a partial/empty read; the observation window kept it verified if the key vanished).
- **MFA step-up on mesh approval** when `ART_MFA_REQUIRED_FOR_SENSITIVE_ACTIONS` is set (was enforced only on run approval).
- **OIDC**: unknown-`kid` JWKS refreshes are rate-limited (`jwks_min_refresh_seconds`, default 30 s; a first
  rotation is still accepted at once), and readiness no longer fetches the JWKS while unexpired keys are cached.
- `fix-npm-audit.yml`: workflow inputs reach the shell only through validated environment variables (was script injection).
- Compose PostgreSQL, Redis and Caddy images pinned by digest.

### Fixed (reliability)
- **Worker**: a failed lease renewal no longer stops renewals or makes `run_job` raise after the result was
  committed; telemetry failures can no longer turn a healthy run into `FAILED`; the local dispatcher survives
  failing jobs/store reads and no longer re-enqueues in-flight runs.
- **Broker**: a failed `XADD` removes its dedup key, and replaying a request for a run still in `CREATED`
  re-dispatches it (a broker outage after commit used to strand the run forever); visibility extension uses
  `XCLAIM JUSTID` with the real consumer, so long jobs are no longer counted as redeliveries and dead-lettered.
- **PostgreSQL**: connection-level failures (`OSError`, timeouts, `InterfaceError`) answer `503` instead of a raw
  500; readiness reports `not_ready` instead of raising; the coordinator pool has connect/acquire/command timeouts.
- **Helm**: the ServiceAccount is a `pre-install,pre-upgrade` hook, so the first `helm install` no longer fails
  on the migration Job; the security audit log goes to a PersistentVolumeClaim (`audit.persistence`, one file per pod) instead of an emptyDir.
- **Production composition**: `ART_SECRET_PROVIDER` now actually builds the AWS Secrets Manager / Vault adapters
  (was always the mounted provider, whatever was configured), shared with the migration and retention scripts;
  `mounted` is a valid value (the Helm default used to be rejected); an `ART_AUDIT_PROVIDER` other than
  `jsonl_file` fails startup instead of being silently ignored. Compose prod keeps the audit log and Redis AOF on volumes.

### Tests
- +26 frontend tests (login, routing/permissions, mesh catalog line, table, dashboard) and direct unit tests for
  mesh verification/execution, remediation pre-approval/workflow, DB-down adapters and pool timeouts.

### Fixed
- **Error mapping at the API boundary**: inventory store write failures answer `503 INVENTORY_STORE_UNAVAILABLE`
  (were `409 RUN_CONFLICT` "Simulation run is unavailable"); a full inventory answers `422 INVENTORY_SIZE_LIMIT`
  (was reported as a dangling reference); mesh store read failures on `GET /mesh/*` answer
  `503 MESH_STORE_UNAVAILABLE` (were an unformatted 500).
- **Idempotent batch replay** no longer re-counts `simulation_created_total`, re-meters usage or re-emits
  `SIMULATION_CREATED` audit events.
- Mesh and compliance PDF rendering moved off the event loop; `GET /mesh/audit` and `/mesh/report` are rate-limited.
- Console: only `409 RESULT_NOT_AVAILABLE` is shown as "not available yet"; other conflicts (approval, cancel,
  incident state) now surface as errors with their request id.
- `GitHubApiClient` is an abstract base class (a missing `request` override fails at construction).
- Strict mypy was failing on `tests/integration/test_row_level_security.py`.

### Changed
- Accessibility: errors are announced (`role="alert"`), detail tabs follow the WAI-ARIA tabs pattern with arrow
  keys, active navigation has `aria-current`, table actions and scenario cards have accessible names/state.
- Mesh page shows the loaded MITRE ATT&CK catalog version and age.
- `docs/api.md` now lists the inventory, ATT&CK and mesh routes; the compliance report permission is documented
  as platform-operator only in README and API docs.

### Added
- **Managed PostgreSQL on Supabase** (`deploy/supabase/`: provisioning SQL, compose override, pinned root CA,
  runbook). Verified with the production API through the Supavisor session pooler.
- **Go-live rehearsal** (`deploy/dev-idp/rehearse.sh` + `docker-compose.rehearsal.yml`): the production compose
  stack against a real OIDC issuer (disposable Keycloak over verified TLS); asserts `/readiness` fully ready and
  real-token authn/authz and tenant isolation end to end, then tears everything down.
- **Autonomous Mesh Defense core** (`art_sim.mesh`, [docs/mesh-defense.md](docs/mesh-defense.md)): deny-by-default
  Policy & Approval Engine (`ALLOW_AUTOMATIC` / `REQUIRE_HUMAN_APPROVAL` / `DENY` / `INSUFFICIENT_CONTEXT`,
  automatic only for validated, reversible, LOW-risk, allow-listed changes), hash-bound patch artifacts,
  sandbox validation (`PASSED/FAILED/INCONCLUSIVE/BLOCKED`), a restricted compare-and-set execution engine with
  snapshot, idempotency, circuit breaker and rollback, live-state verification and recurrence detection, an agent
  registry with tool allowlists and a mediated bus, an 18-state incident workflow and per-tenant hash-chained audit.
  Lab fixture only; no real connector exists yet.
- **Versioned MITRE ATT&CK catalog** ([docs/attack-catalog.md](docs/attack-catalog.md)): strict STIX parser, validated and
  atomic download from the official repository (`scripts/fetch_attack_catalog.py`), version + upstream SHA-256 provenance,
  `GET /api/v1/attack/catalog` and `/attack/techniques/{id}`. The mesh cycle report resolves operator-asserted rule->technique
  mappings against it and flags ids the catalog does not contain. Verified against the real v20.1 bundle (718 active techniques).
- **Mesh production hardening**: sliding-window circuit breaker (was a lifetime cap), bounded reads (open incidents + audit tail after a verified
  head, periodic full re-verification), open-incident bound, paginated listing, `POST /incidents/{id}/close`, validation freshness
  (`max_validation_age_minutes`), exceptions block the touched incidents instead of leaving them stuck, connector failures answer `502`,
  `GET /api/v1/mesh/status` (scope and policy expiry), aggregate `mesh_*` metrics, migration `0007`, ATT&CK fetch shipped in the image and
  scheduled (compose `intel-fetch`, Helm `intel.attack`), runbooks, demo guide and [threat model](docs/mesh-threat-model.md).
- **Mesh observation window and cycle report**: `Policy.observation_window_minutes`; `POST /api/v1/mesh/incidents/{id}/monitor`
  re-checks a verified fix, blocks on recurrence/new violations and closes the incident only after a clean window;
  `GET /api/v1/mesh/report?format=json|pdf` counts recommended, human-approved, executed, rolled-back and verified
  separately (with data source, audit-chain status and limitations). Operations on an incident in the wrong state now
  answer `409 INCIDENT_STATE` (approving a non-pending incident used to be a silent no-op).
- **Mesh persistence, API and console**: `/api/v1/mesh/{incidents,scan,audit}` and approve/reject (permissions `mesh:read`,
  `mesh:operate`; approver taken from the token, bound to the patch hash), durable `PostgresMeshStore` (migration `0006`,
  forced RLS, append-only audit rows, per-organization advisory lock), state recovery after restart, a **Mesh defense**
  console page, and the DR drill now seeds and restores the two new tables (13 forced tables, 14 policies).
- **Tenant inventory and explainable remediation priorities** ([docs/inventory.md](docs/inventory.md)):
  `POST /api/v1/inventory/import`, `GET /api/v1/inventory`, `GET /api/v1/inventory/priorities`,
  `DELETE /api/v1/inventory/assets/{id}`. Operator-supplied assets, relationships and findings are
  ranked by CVSS, EPSS, CISA KEV, validated-exploit evidence, business impact and the share of the
  tenant's own attack-route mass through the asset (`route_mass_share`). Unknown factors are listed,
  never assumed. Permissions `inventory:read` (all roles) / `inventory:write` (operator, admin).
- **Durable inventory in PostgreSQL** (migration `0004`): tenant-keyed tables with composite foreign
  keys, forced row-level security (`WITH CHECK` included) and a store that narrows its own scope to a
  single tenant for every statement. `inventory: ok` joins `/readiness`; the DR drill seeds and
  restores inventory rows and asserts 10/10 tables stay under RLS.
- **Threat-intelligence pipeline**: `scripts/fetch_intel_feeds.py` (allow-listed HTTPS hosts,
  redirect and size bounds, validation before atomic publication), `FileIntelSource` (reload on
  change, keeps the last good data, reports age and errors), compose `intel-fetch` service and Helm
  `intel` CronJob. Verified against the live feeds: 1,779 KEV entries and 402,773 EPSS scores.
- **Offline inventory importers** (`art_sim.inventory.importers`, `scripts/inventory_sync.py`): convert saved
  `aws ec2/rds/iam/s3/inspector2` and `kubectl` JSON into inventory bundles with deterministic ids (re-sync updates),
  relationships only where the export proves them, warnings for what cannot be resolved, API-sized chunks, and a
  refusal to send a bearer token over plain HTTP. Tested with real AWS response shapes (moto) and end to end through the API.
- **Choke Points over the tenant's own inventory** (`GET /api/v1/inventory/exposure`): the exposure engine now runs on
  the organization's imported topology, not only on the built-in simulation fixtures. When it cannot run it says why
  (no relationships / internet entry point / crown jewel). Metered once per distinct inventory content hash. Shown in
  the console under *Priorities*.
- **Durable, cap-safe usage ledger** (`PostgresUsageLedger`, migration `0005`) and operator billing files
  (`ART_BILLING_PLANS_PATH` / `ART_BILLING_SUBSCRIPTIONS_PATH`, strictly validated, none shipped). Entitlement checks
  are now asynchronous and `consume` is one atomic check-and-record under a per-(organization, metric) advisory lock,
  which closes the documented overshoot across replicas; 60 concurrent consumers from two pools at a cap of 10 record
  exactly 10. Helm `billing.*` values mount the files; `/readiness` reports `billing_ledger`.
- **PDF control-evidence report**: `GET /api/v1/compliance/report?format=pdf` (platform operators
  only) and a *Download PDF* button on the Governance page. A dependency-free, deterministic PDF 1.4
  writer (standard Helvetica, no active content: no JavaScript, links, launch actions or embedded
  files) that carries exactly the markdown report's wording: evidence availability, never a verdict.
  Validated with an independent reader (`pypdf`, strict mode, cross-reference offsets checked).
- **Priorities page** in the console (ranked table, per-finding explanation, feed-freshness banner,
  unknowns shown as unknown). The asset-count entitlement (`require_asset_count`) is now enforced on
  import and the `assets_monitored` gauge is measured.

### Fixed
- The coordinator pool now also declares `app.scope` with a session `SET` on connect and in asyncpg's
  release reset query: poolers (Supavisor, PgBouncer, RDS Proxy) drop custom startup parameters, which left
  the store seeing no rows behind them (it failed closed). Requires asyncpg >= 0.31.

### Security
- **The Helm chart could not start the API (found by comparing it with the application, not by linting).**
  The production composition requires 10 variables the chart never set (`ART_BROKER_ENDPOINT`, `ART_BROKER_QUEUE`,
  `ART_TLS_TERMINATED_UPSTREAM`, `ART_TRUSTED_PROXY_HOPS` and the six `*_RETENTION_DAYS`), so every pod would have
  failed its configuration check. `helm lint` and `helm template` pass on such a chart. The chart now sets them
  (retention values are the documented starting points and still need operator sign-off) and
  `tests/unit/test_helm_required_env.py` fails if the application gains a requirement the chart or
  `docker-compose.prod.yml` does not provide.
- **CI failed on a private repository for reasons unrelated to the code.** Build-provenance attestations and
  the code-scanning SARIF upload exist only for public repositories (or with Advanced Security), so
  `attest-release`, `attest-container` and both `Analyze` jobs failed with "Feature not available" / "Code scanning
  is not enabled". The attestation jobs now run only when `github.event.repository.private == false` (skipped, not
  green, while private), and CodeQL still analyses but keeps the SARIF as a workflow artifact instead of
  uploading it. Nothing was removed: making the repository public re-enables both with no change. While private
  there is **no signed provenance** (`docs/supply-chain.md`).
- **Logout did not revoke the token (audit B2).** Access tokens stayed valid until `exp` after logout. Logout
  now records the token id (`jti`, or a SHA-256 fingerprint when absent) in a revocation store checked on every
  authenticated request; production requires a shared store (new Redis adapter, an unreachable store answers 503).
  The OIDC adapter also rejects tokens issued for longer than `ART_OIDC_MAX_TOKEN_LIFETIME_SECONDS` (default
  3600). **Operational note:** an IdP issuing longer-lived access tokens must be reconfigured, or logins fail.
  Verified against a real Redis 7 container as well as fakeredis.
- **CPU-bound analysis ran on the event loop (audit B3).** The exposure analysis blocked every other request
  while it computed. It now runs in a worker thread and has its own per-user budget
  (`ART_ANALYSIS_REQUESTS_PER_MINUTE`, default 30). The new test measures event-loop gaps and fails if the
  analysis is moved back onto the loop.
- **Generated Kubernetes objects used a third party's domain (audit B1).** Labels/annotations used
  `ctem.openai.com`. They now use `ctem.art-sim.invalid` (reserved TLD, one constant in
  `remediation/annotations.py`). **Breaking for generated artifacts:** their content (and hash) changes, and a
  NetworkPolicy generated earlier selects pods by the old label key, so workloads labelled for an old policy must
  be relabelled when the new policy is applied. Runs already persisted keep their original artifacts.
- **Compliance report readable by any tenant administrator (audit M2).** The report describes the platform
  (attestation owners and references), not a tenant. `compliance:read` moved from the tenant `admin` role to a
  new `platform_admin` role that is honoured only inside `ART_PLATFORM_ORGANIZATION_ID` (unset = nobody; a role
  claim in another organization is refused and audited). `compliance_report` is no longer a plan feature.
- **The image started the development composition by default (audit M1).** The Dockerfile `CMD` was
  `uvicorn art_sim.api.main:app`, whose `Bearer development:admin:x` tokens are forgeable. It is now the
  fail-closed production entrypoint; docker-compose.yml, the README `docker run` and `scripts/reproduce.sh`
  request the development composition explicitly. A test guards the Dockerfile, Compose and Helm commands.
  Verified on a freshly built image: started with no override it exits 1 with a configuration error; with the
  explicit development command it runs hardened (read-only, no capabilities) and answers 401 anonymously.
- **Cross-tenant disclosure in the admin security view (audit A1).** `GET /api/v1/security/status`
  returned the recent security events of *all* tenants (subjects, run ids) to any organization's
  administrator, because audit events carried no tenant. Events now record `organization_id` and
  every sink (`InMemory`, JSONL, SIEM-forwarding) filters by it; the JSONL read scans the whole log so
  a noisy neighbour cannot push a quiet tenant's events out. Unauthenticated/system events have no
  tenant and are shown to no tenant. Old log lines still parse and the hash chain still verifies.
- **Per-address rate limiting was keyed on the proxy (audit A2).** `ART_TRUSTED_PROXY_HOPS` was
  validated but never used, so behind an ingress every user shared one per-address bucket (60/min):
  one noisy client could lock out all others. The limiter now uses the N-th `X-Forwarded-For` entry
  from the right (forged left entries ignored, peer fallback when the header is absent or malformed)
  and a new per-user budget (`ART_USER_REQUESTS_PER_MINUTE`, default 120, keyed by tenant + subject)
  no longer depends on the address. Reverting either fix makes the new tests fail.

### Added
- **Hypothetical launch plans and pricing mechanics** (`art_sim.billing.examples`, not loaded by default):
  Starter / Team (299 / 499 USD per month, -20% annual) and a per-asset Enterprise plan with volume tiers
  (30 / 25 / 20 USD per asset-year). New: annual billing interval, negotiated per-subscription discount,
  volume asset tiers, `assets_monitored` gauge (unknown until a connector reports it), invoice preview with
  its arithmetic, and API feature gating (`402 FEATURE_NOT_IN_PLAN` for Choke points / compliance report).
  Admin Governance page shows the basis, interval and "not measured". Prices are a hypothesis from the
  benchmark below, to be validated with real prospects.
- **Pricing benchmark** ([docs/pricing-benchmark.md](docs/pricing-benchmark.md)): sourced market research on what
  Tenable, Rapid7, Pentera, BAS vendors, XM Cyber, Intruder and Kubecost charge, with confidence levels
  (most vendors publish no list price) and the gaps it exposes in the billing model. No prices were
  added to the code.
- **Compliance evidence and SaaS metering** ([docs/compliance-and-billing.md](docs/compliance-and-billing.md)):
  - `art_sim.compliance`: 56 controls across SOC 2, ISO 27001:2022, NIST CSF 2.0 and CIS v8 mapped to
    17 platform capabilities. Statuses are evidence availability (`evidence_available`,
    `partial_evidence`, `no_evidence`, `out_of_platform_scope`), never "compliant". Artifacts are
    checked on disk (SHA-256); production facts need dated, owned, non-stale operator attestations;
    test evidence is disclosed as "exists, not proven run" unless CI results are supplied. Gaps such
    as encryption at rest are reported, not hidden.
  - `art_sim.billing`: operator-defined plans (no prices shipped; unknown price is unknown, not zero),
    per-period hard quotas, idempotent per-tenant usage ledger, fail-closed entitlements, `402
    QUOTA_EXCEEDED`, non-binding invoice preview. No payment provider; the ledger is in-memory
    (`ledger_durable: false`) and production composition leaves billing unconfigured.
  - Command Center: admin-only **Governance** page (framework selector, evidence status counts with the
    disclaimers always visible, per-control gaps, plan/period/usage and the invoice preview showing
    "not configured" for an unpriced plan). Verified in a real browser against the running API.
  - `GET /api/v1/compliance/report` and `GET /api/v1/billing/usage` (admin-only, new permissions
    `compliance:read` / `billing:read`); simulation create/batch and exposure analysis are metered when
    billing is configured. 30 new tests.
- **CTEM analytical core** ([docs/ctem-engine.md](docs/ctem-engine.md)), pure Python and offline:
  - `art_sim.exposure`: weighted exposure graph (ease index, not a probability), Dijkstra/BFS,
    Brandes betweenness, degree/closeness, Dinic min-cut, CNM communities, replacement-path
    critical paths, single points of failure, bounded route enumeration, a **Choke Point engine**
    (route-mass risk reduction, residual risk, alternative routes, greedy plan, what-if simulation,
    betweenness reported but never used alone). Mitigation cost/time are never invented.
  - `art_sim.intel`: strict CISA KEV / EPSS parsers, DETECTED/CONFIRMED/INFERRED finding status,
    configurable explainable prioritisation (missing factors excluded, not assumed), and an ATT&CK
    coverage matrix that requires recorded evaluation evidence.
  - `art_sim.finops`: Kubecost allocation parser, MEASURED/PROJECTED/ESTIMATED cost kinds,
    attribution that cannot double-count shared spend, and a business-impact statement where every
    unknown prints as "no disponible". Kubecost is fixture-verified only.
  - `GET /api/v1/simulations/{run_id}/exposure`: Choke Points, minimum cut, single points of failure
    and dangerous trusts for the run's Shadow topology, through the same organization-scoped
    mediation as every run route (cross-tenant -> 404, indistinguishable from unknown).
  - Command Center: new **Choke points** tab on the run detail page (ranked mitigations with risk
    reduction, residual risk, alternative routes, betweenness rank beside the real reduction,
    minimum cut, single points of failure, greedy plan). Unknown cost/time render as "not available",
    never as zero; the data source and methodology are always shown.
  - 51 new unit tests (hand-computed centrality values, min-cut, bypass and betweenness-vs-reduction
    scenarios, exact cost conservation).

### Security
- **Database-enforced tenant isolation (closes `DS-RLS-POSTURE`).** Migration `0003` adds a real
  `organization_id` column and forced row-level security with a policy on all seven operational
  tables; an unscoped connection with the application's own credentials now sees zero rows and
  cannot write. The store declares its scope in the connection startup packet
  (`create_coordinator_pool`), narrows tenant-facing listings to a single tenant per transaction,
  and fails readiness closed if a pool lacks the scope. See [docs/bas.md](docs/bas.md).
- Dependency CVEs closed: `certifi`, `langgraph`, `langgraph-checkpoint-sqlite`, `langgraph-sdk` and `opentelemetry-*` upgraded in both
  locks; frontend `vite`, `zod` and `launch-editor` (3 high advisories) fixed, and the frontend's
  `latest` ranges replaced by caret ranges pinned to the audited versions.

### Fixed
- **The Choke points tab was only checked by unit tests; a real browser pass found two defects.**
  The mitigation table overflowed and hid the "Betweenness rank" and "Cost · time" columns (a
  `<caption>` stretched the first column), and the greedy plan broke ties by label alone, so it could
  start with a relationship while the ranking's best single fix was an asset. The plan now uses the
  ranking's tie-break (gain, known cost, asset before relationship, label).
- **The OIDC adapter rejected every token a genuine IdP issues.** It required the `nbf` claim, which
  RFC 9068 access tokens do not carry and Keycloak omits. Found by the new suite that runs the
  adapter against a real Keycloak over TLS (`deploy/dev-idp/`, `tests/integration/test_oidc_keycloak.py`,
  7 tests, also run in CI). `nbf` is still enforced whenever it is present; tampered, wrong-audience,
  wrong-issuer and untrusted-TLS tokens are still rejected, and tenant isolation is proven end to end
  with real tokens.
- **The runtime image could not run its own migrations or retention job**: `alembic`/`sqlalchemy`
  were not in `requirements-runtime.lock` and `scripts/`, `migrations/`, `alembic.ini` were not in
  the image, so the Helm migration Job and retention CronJob would have failed. They now ship in
  the image (root-owned, read-only to the app user) and the runtime lock includes the migrations
  extra at the same versions as the tested dev lock.
- **Weekly disaster-recovery drill failed on the hosted runner**: it used the host's
  `postgresql-client`, whose major version drifted from the PostgreSQL 16 server. All `psql` /
  `pg_dump` / `pg_restore` / `pg_isready` calls now run inside the matching server container; the
  drill also asserts that RLS survives the restore. Re-executed locally: `DR_DRILL_RESULT=PASS`.
- Demo evidence files were written with the platform's newline convention, so their committed
  SHA-256 hashes never reproduced on Windows; they are now byte-identical everywhere.
- A test built its "not yet valid" JWT at collection time, so it started passing wrongly once a
  full run lasted longer than five minutes (found by a 7-minute suite run); it is now lazy.

### Changed
- Production deployment separates identities: `ART_MIGRATION_DATABASE_DSN` (schema owner, migration
  Job only) vs `ART_DATABASE_DSN` (unprivileged application role). `docker-compose.prod.yml` gains
  the one-shot `migrate` and `db-roles` services; the Helm chart gains
  `secrets.databaseMigrationDsnSecretName`. New: `deploy/postgres/app-role.sql`.
- CI now lints and renders the Helm chart (pinned `alpine/helm` image). Bumps (Dependabot #24, #25, #27, #29 applied by hand, SHAs verified against the GitHub API):
  Python 3.13.18 base image (digest-pinned; 3.13.17 as proposed by Dependabot carried a Critical CVE that the hosted Grype gate caught, fixed in 3.13.18), `actions/setup-python` 7.1.0,
  `ossf/scorecard-action` 2.5.0, `actions/attest-build-provenance` 4.2.2.

### Added
- **Breach-and-attack simulation** (`python -m art_sim.bas`, `make bas`): 34 reproducible attacks
  against a synthetic two-tenant lab (cross-tenant access on every run route, identifier
  enumeration, organization spoofing, idempotency-key collision, role escalation, SQL / header /
  type-confusion injection, prompt injection against the planner context). Every attempt is
  recorded by **AegisTrace**, a hash-chained forensic log verifiable with
  `scripts/verify_audit_log.py`. Runs in CI against SQLite and a real PostgreSQL. See
  [docs/bas.md](docs/bas.md).
- **Written-authorization gate for the BAS**: `python -m art_sim.bas` refuses to run (exit 3,
  nothing created) without a valid `authorizations/local-lab.json` — named owner, scope exactly
  `local-lab`, loopback-only backends, validity window of at most 90 days, bound to the digest of
  the reviewed attack catalogue. The authorization is the first record of every forensic log.
- **Scenario catalogue** (10 scenarios, each with objective, success criterion and failure
  consequence; [docs/bas-scenarios.md](docs/bas-scenarios.md) is generated from the code) and a
  per-scenario status in the report.
- **Reproducibility fingerprint** of a campaign, pinned in `expected_fingerprint.sha256` and
  verified across independent processes.

### Security
- `PromptInjectionSanitizer.sanitize_text` was bypassed by zero-width characters, soft hyphens and
  look-alike letters (e.g. `ig<ZWSP>nore all previous instructions`). Text is now NFKC-normalised,
  invisible format characters are removed, and look-alikes are folded before matching. The
  function is not on a production path today (the planner context is an allow-list), so this is
  defence in depth.

### Breaking
- **Organization (tenant) isolation.** OIDC tokens must now carry a verified organization claim
  (`org_id`, or `ART_OIDC_ORGANIZATION_CLAIM`); a token without it is rejected. Deployments that
  do not issue the claim must opt in explicitly with `ART_OIDC_DEFAULT_ORGANIZATION=<id>`.
  Run records gain `organization_id` (rows written before this default to `default`).
  Idempotency keys are now namespaced per organization, so a client retrying a request created
  *before* the upgrade may create one new run.
- The durable security-audit file is now hash-chained envelopes (`seq`, `prev`, `hash`, `event`).
  Readers accept the previous one-event-per-line format; new lines are chained.

### Fixed
- **Migration `0001` failed on PostgreSQL**: seven `CREATE TABLE` in one statement are rejected
  by asyncpg, so the Helm migration Job could never have succeeded.
- `SiemForwardAuditSink.close()` raised `CancelledError` on every graceful shutdown.
- OTLP telemetry readiness reported healthy with the collector unreachable.
- `scripts/backup_restore_drill.sh` raced the PostgreSQL image's temporary init server.
- `migrations/env.py` disabled every other logger in the process.
- CI gates that were red: strict mypy (5 errors) and Bandit (2 findings).

### Added (2026-10-09 validation pass)
- **Approval review window**: `approval_ttl` enforced inside the decision compare-and-set;
  HTTP 410 `APPROVAL_EXPIRED`; `ART_APPROVAL_TTL_SECONDS` (production default 24 h).
- **Tamper-evident audit**: hash chain, `scripts/verify_audit_log.py`, SIEM reconciliation.
- **Checkpoint deserialization allow-list** for LangGraph state.
- **Lab demo**: `python -m art_sim.demo` — one command, synthetic estate, before/after graph,
  explained risk score, human approval, audit evidence, reproducible report ([docs/demo.md](docs/demo.md)).
- **Clean-clone reproduction**: `scripts/reproduce.sh` + evidence bundle ([docs/reproducibility.md](docs/reproducibility.md)).
- **Integration verification** against real PostgreSQL, Redis, OpenTelemetry Collector and Vault,
  and the AWS Secrets Manager API via `moto` ([docs/integrations.md](docs/integrations.md)).
- Tests: approval controls, organization/role matrix, audit integrity, lifecycle integrity on
  SQLite and PostgreSQL, mid-graph checkpoint recovery.
- `Dockerfile`: optional BuildKit `ca_bundle` secret (TLS-intercepting proxies) and
  `OS_UPGRADE` build arg (default `true`; `false` yields a non-releasable local image).
- `requirements.lock` regenerated and now complete (it was missing alembic, SQLAlchemy, boto3,
  hvac, moto and respx).

### Security
- Container image now closes every fixable OS CVE: the runtime stage runs `apt-get upgrade`
  (66 High → 0 fixable High/Critical), and `.grype.yaml` enforces an `only-fixed`, fail-on
  `high` policy with one documented CPython pre-release disposition.
- Runtime dependencies are hash-pinned; the image is built with `--require-hashes`, so the
  build fails if any dependency is tampered with or a hash is missing.
- Added CodeQL (`security-extended`) analysis for Python and TypeScript, Dependabot weekly
  updates (pip, npm, GitHub Actions, Docker), and a pre-commit config (ruff, bandit,
  gitleaks, private-key detection).
- Added Bandit static analysis to CI and a strict Content-Security-Policy injected into the
  production frontend build.
- Added `SECURITY.md` (disclosure policy and secret handling).

### Added
- `docker-compose.yml` for a one-command hardened local stack (optional Neo4j under the
  `shadow` profile) and a `Makefile` task runner.
- MIT `LICENSE` with a non-binding defensive-use notice.
- `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, this changelog, issue/PR templates, `CODEOWNERS`, and `.editorconfig`.
- **Real production secret adapters**: `AwsSecretsManagerProvider` (AWS Secrets Manager)
  and `VaultSecretProvider` (HashiCorp Vault KV v2), implementing `ExternalSecretProvider`
  alongside the existing `MountedSecretsProvider`.
- **Direct SIEM audit forwarding**: `SiemForwardAuditSink` composes durable local capture
  with best-effort, retried HTTP delivery to a SIEM/HEC endpoint, never losing an event to
  a SIEM outage.
- **Versioned PostgreSQL migrations**: Alembic (`migrations/`, `scripts/run_migrations.py`,
  a Helm pre-install/pre-upgrade hook `Job`), replacing ad hoc `CREATE TABLE IF NOT EXISTS`
  as the production schema-evolution path. `PostgresOperationalStore.initialize()` remains
  as a dev/bootstrap convenience.
- **Automated data-retention purge job**: `art_sim.retention.job.RetentionJob`, PostgreSQL
  purge methods (`purge_expired_runs`/`_checkpoints`/`_results`) and
  `RedisStreamsBrokerTransport.purge_dead_letter`, enforcing the `ART_*_RETENTION_DAYS`
  policy table in `docs/data-retention.md` for the first time, with dry-run support, an
  audit event per run, and a Helm `CronJob` (disabled by default).
- **Executable disaster-recovery drill**: `scripts/backup_restore_drill.sh` runs the
  documented backup → failure → restore → verify procedure against disposable PostgreSQL
  containers it creates itself, scheduled weekly in `.github/workflows/dr-drill.yml`.
- **TLS edge configuration**: a Helm `Ingress` template (cert-manager annotations) and a
  Caddy `docker-compose` overlay for non-Kubernetes deployments, documented in
  `docs/tls-edge.md`.
- **Independent container-provenance verification**: the container image is now pushed to
  GHCR by digest and attested (`attest-container`); a separate `verify-container-provenance`
  CI job and `scripts/verify_image_provenance.py` re-verify that attestation independently
  (a deploy pipeline or operator can run the same script against the digest it is about to
  promote) — see `docs/supply-chain.md`.

### Changed
- README elevated with badges, a 60-second quickstart, a verified-operational section, and
  updated supply-chain / production-readiness status (NOT READY only pending external infra).

### Verified
- 184 backend tests, 20 frontend tests, Ruff, strict Mypy (100 files), Bandit (0 findings),
  pip-audit, npm audit, Gitleaks (full history, 0 leaks), and the Grype image gate all pass.
- End-to-end Shadow pipeline validated against a live Neo4j instance: seed → recon → MITRE
  planning → simulation → human approval → verification, reducing simulated risk 51.0 → 0.0.

### Confirmed (hosted)
- GitHub Actions `ci`, `codeql`, and `scorecard` workflows pass on `main` (hosted runners),
  including container build, Grype `high` gate, SBOMs, and build-provenance attestation.

### Security (defense-in-depth)
- Added adversarial test batteries for the prompt-injection sanitizer (control-char
  stripping, instruction-marker redaction, length bounding) and credential redaction
  (bearer/JWT/password/token shapes fully redacted, no partial leakage).
- Hardened the Cypher validator: `CREATE`/`REMOVE` forbidden outright and write clauses
  (`MERGE`/`SET`) rejected under read intent, so a read can never mutate the graph even if
  the forbidden list is relaxed. Added 33 adversarial tests (all real production queries
  pass; 24+ injection attempts fail closed). Backend suite now 184 tests.

### Added (production adapter)
- First concrete production adapter: `RedisRateLimiter` for the distributed rate-limit port
  (`pip install .[redis]`). Atomic sliding-window log via a single Lua script, so the limit
  holds across replicas. 8 tests (limit enforcement, independent keys/policies, window
  rollover, concurrency = exactly N allowed, backend-error mapping) using fakeredis[lua].
  Backend suite now 192 tests.

### Added (simulation coverage)
- Enriched the scenario catalog from 5 to 8 Shadow scenarios and completed the MITRE
  technique mapping for every relationship type: CONTAINER_ESCAPE→T1611 (Escape to Host),
  CREDENTIAL_ACCESS→T1552 (Unsecured Credentials), IAM_ASSUME_ROLE→T1548 (Abuse Elevation
  Control), ACCESS→T1210 (Exploitation of Remote Services). New scenarios: container
  breakout, IAM privilege chain, credential harvest. Verified end-to-end (succeeded +
  verified) through the live API. Backend suite now 200 tests.

### Security (robustness: fuzzing + mutation)
- Added dependency-free randomized fuzzing (3,000 iterations each) for the Cypher validator,
  prompt-injection sanitizer, and credential redaction, asserting their invariants. The fuzz
  suite found and fixed a sanitizer non-idempotency at the truncation boundary (trailing
  whitespace could reach the planner). Backend suite now 210 tests.
- Added on-demand mutation-testing config (`make mutation`, mutmut; Linux/WSL) targeting the
  security-critical modules so surviving mutants reveal weak test assertions.

### Added (production adapter)
- Second concrete production adapter: `OtlpTelemetrySink` for the external telemetry port
  (`pip install .[telemetry]`). Maps the bounded metric vocabulary to OpenTelemetry
  counters/histograms and agent executions to correlated spans; high-cardinality ids go on
  spans, not metric labels. 7 tests via in-memory OTel exporters (counter sum, histogram
  sum/count, span attributes, error status, health flush, backend-error mapping).
  production-readiness: 'Concrete telemetry exporter' now IMPLEMENTED. Backend suite now 217.

### Added (production adapters)
- `JsonlDurableSecurityAuditSink`: durable append-only (fsync) security-audit sink satisfying
  `DurableSecurityAuditSink`; survives restarts; stores the same redacted typed events.
- `MountedSecretsProvider`: external secret provider reading Docker/K8s mounted secrets, with
  strict name validation and base-dir containment (path-traversal-safe), satisfying
  `ExternalSecretProvider`. Both stdlib-only, opt-in, fully tested.
- production-readiness: 'Concrete durable audit adapter' and 'Concrete managed-secret adapter'
  now IMPLEMENTED. Backend suite now 239 tests.
- Made the Redis adapter's EVAL typing stub-version-agnostic (await via Any) so mypy passes
  under both the locked redis and newer local stubs.

### Added (production adapter)
- `RedisStreamsBrokerTransport` + `RedisStreamsJobConsumer`/`RedisStreamsJobDelivery`:
  real Redis Streams broker satisfying `BrokerTransport` and the consumer/delivery contract.
  Publish idempotency via SET NX dedup; at-least-once with explicit XACK; visibility
  redelivery of stalled jobs via XAUTOCLAIM; dead-letter stream for poison jobs. Paired with
  the existing BrokerSimulationDispatcher (DISTRIBUTED). 10 tests via fakeredis (idempotency,
  receive/decode, ack, timeout reclaim with attempt increment, DLQ, cancellation, pause).
- production-readiness: 'Concrete broker adapter' now IMPLEMENTED. Backend suite now 249 tests.
  Only the PostgreSQL operational store remains among the major NOT-IMPLEMENTED adapters.

### Added (production adapter — capstone)
- `PostgresOperationalStore`: server-grade asyncpg implementation of the full OperationalStore
  contract (runs, idempotent creation, approval CAS, worker leases/fencing, checkpoints with
  integrity, immutable results/reviews, append-only audit). Mirrors the SQLite store's logic;
  uses `SELECT ... FOR UPDATE` row locks (the Postgres equivalent of BEGIN IMMEDIATE) and
  timestamptz comparisons. Opt-in via `pip install .[postgres]`.
- 9 integration tests against a REAL PostgreSQL (dev container / CI service) covering
  single-owner acquisition, fencing-token increment on lease expiry, stale-worker rejection,
  approval CAS idempotency, idempotent creation, cancellation, and health. CI now runs a
  postgres:16 service so these execute (not skip). Backend suite now 258 tests.
- Every application-side production adapter now has a concrete implementation; production
  readiness is gated only by connecting them to live vendor services (deployment-owned).

### Added (deployment + production composition — final mile)
- Production composition root `art_sim.api.compose.build_production_app()` wires all six real
  adapters (OIDC, PostgreSQL store, Redis Streams broker, Redis rate limiter, OTLP telemetry,
  durable audit, mounted secrets) from env and passes create_production_app's fail-closed
  capability contract; `art_sim.api.serve` is the production ASGI entrypoint.
- Helm chart (deploy/helm/art-sim): hardened Deployment (non-root, read-only rootfs, drop ALL
  caps, seccomp), probes, HPA, PodDisruptionBudget, NetworkPolicy, projected secret volume.
  Validated with helm lint + helm template + rendered-manifest hardening assertions.
- docker-compose.prod.yml + OTLP collector config: full production-like stack.
- Verified END-TO-END: the production container starts and /readiness reports database,
  broker, secret_provider, rate_limiter, audit and telemetry all `ok` (6/7 adapters live);
  only identity_provider needs a real OIDC tenant. Grype gate still passes with the added
  adapter dependencies (runtime lock now ships them, hash-pinned). Backend suite now 261 tests.
- production-readiness: 'Deployment automation' now IMPLEMENTED.
