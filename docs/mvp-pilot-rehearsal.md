# Isolated MVP pilot acceptance rehearsal

Run the product's production composition with a fresh local PostgreSQL, shared Redis,
OTLP collector, worker, two API replicas and a real TLS Keycloak fixture. The harness
generates its credentials, OTP factor, certificate and fictional inventory for each run.
It accepts no customer database, token, endpoint, cloud account or production IdP input.

From the repository environment, with Docker Compose v2 and OpenSSL available:

```powershell
$env:PYTHONPATH=(Resolve-Path src).Path
.\.venv\Scripts\python.exe scripts/rehearse_mvp_pilot.py --output var/pilot-local.json
```

On Linux with the repository installed:

```bash
python scripts/rehearse_mvp_pilot.py --output var/pilot-local.json
# Compatibility entrypoint; arguments are forwarded to the same Python harness.
bash deploy/dev-idp/rehearse.sh --output var/pilot-local.json
```

The output parent must exist; omit `--output` to generate a unique receipt under `var/`.
An existing output file is never overwritten. Exit 0 means the isolated acceptance run
passed; exit 2 means setup, a check or cleanup failed. Receipts always retain
`scope=isolated-compose-production-rehearsal` and `customer_production_ready=false`.
The receipt's checks record what actually ran; a local skip or configuration-only success
does not become a pilot acceptance claim.

## Isolation and credentials

Each run owns a random Compose project, image tag and private `var/pilot-run-<nonce>`
directory. It first refuses an existing project footprint. All published ports are
ephemeral **127.0.0.1** bindings; PostgreSQL, Redis and OTLP publish no host port. Remote
Docker endpoints and the old `ART_REHEARSAL_EXTERNAL_DSN_FILE` mode are refused. The
harness never upgrades, writes to or cleans up an existing customer database.

The configuration is cloned from `docker-compose.prod.yml`, preserving production
startup, read-only filesystems, capability removal, role provisioning, persistence and
runtime authentication. The external intelligence fetch service is omitted because
the journey uses explicit fictional data. The API and worker use only a generated
application-secret mount. The migration service alone receives the schema-owner DSN.
The two APIs and worker write independent audit files on the run's shared named volume.

Keycloak uses the repository's pinned image and a fresh self-signed lab CA. Real password
and OTP authentication executions populate AMR; the test does not hardcode a positive
MFA claim. User passwords, OTP material, app/owner database passwords and approval keys
are generated for this run. Host directories use POSIX 0700 and generated files 0600.
A one-shot fixture installer copies a fixed allowlist into separate named volumes:
application credentials, migration credentials, Keycloak fixtures and the application's
IdP CA. Files use 0400 and directories 0500, owned by their pinned non-root image UID
(10001 for application/migration, 1000 for Keycloak). Runtime mounts are read-only and
never expose migration credentials to the API or worker. Readers start only after
installation succeeds. The installer alone runs as root with no network, a read-only
root filesystem, all capabilities removed except CHOWN and DAC_OVERRIDE, and only
this run's private input and fixture output volumes mounted. On Windows, operators must
also protect the checkout's `var/` directory with suitable ACLs; POSIX modes are not
Windows ACL controls.

## Acceptance evidence

The operator review also exercises late contradictory evidence at the same timestamp
as an accepted verification. Closing must fail, a later verification must be renewed
with MFA, both proofs must remain in the exported history, and the recurring episode
must be investigated and closed separately. This runs against the actual PostgreSQL
composition and collector, not only the in-memory service.

The harness waits for both replicas to report every runtime dependency healthy, then
executes the production preflight inside the API. The real HTTP journey checks:

- Anonymous/forged credentials and viewer mutations are refused; another tenant cannot
  see or act on the fictional inventory, finding, incident or simulation.
- Inventory preview does not write; explicit import and asset-filtered finding selection
  use the production database and verified identity.
- The collector sends and resumes with stable event IDs; a replay creates no duplicate
  incident. An actual case supports a governed playbook, later collector evidence,
  MFA-protected resolution, CAS conflict refusal, closure and verified evidence export.
- A queued shadow simulation runs through the real worker; its review requires the
  generated OTP-backed identity where approval is needed.
- A session accepted by the second API is refused there after logout on the first API,
  exercising shared Redis revocation across actual replicas.
- The GET-only deployment checker validates identity, durable data, security headers and
  internal readiness against the same live stack before logout; its own report retains
  the limits of point-in-time observations.

The JSON receipt contains fixed check identifiers, results, timings and isolation metadata.
Public diagnostics never echo process output, configuration, passwords, DSNs, tokens,
realm contents or arbitrary exception text. Subprocess diagnostics go to a private
0600 log in the run directory and are not a CI artifact. The CI workflow publishes only
the redacted receipt. The database backup/restore and governed-retention suites remain
separate checks; this journey does not claim that it exercised those operations itself.

## Cleanup and retained runs

On ordinary completion or failure, cleanup selects container, network, volume and image
IDs by **both** this run's nonce and Compose project label, validates their shape, then
removes only those IDs. It never runs a global prune, fixed-project `down -v` or orphan
cleanup. Private work deletion additionally requires its original marker and a resolved
direct child of this checkout's `var/` directory. If cleanup cannot be confirmed, the
receipt fails and identifies the retained private directory for protected operator review.

`--keep` (or `KEEP=1` with the shell wrapper) explicitly leaves only this generated
project and private configuration in place. Inspect its receipt and local Compose file
through protected tooling. Those files contain disposable credentials; do not upload
them with the receipt. A kept rehearsal is still a local lab and is not a shared
customer environment. Keep its ports private and remove its labelled resources when
finished.

The harness bounds individual commands, startup readiness and the HTTP journey. It
records only fixed worker state transitions and, on failure, allowlisted lifecycle
and database-error category counters. Raw worker logs, SQL, exception messages and
credentials are excluded from the public receipt.

Upgrade API and workers together for this prelaunch release: message payloads keep
schema v1, while deterministic deduplication IDs now include the recorded approval
phase. Existing payloads remain decodable; database fencing still prevents parallel
ownership. Repeated dispatches during a live lease reuse that lease's attempt.

The harness
does not configure a customer's domain, browser PKCE client, edge certificate, monitoring
alerts, backup policy, commercial records or production retention decision. These still
require deployment-specific verification; a successful fictional journey cannot establish
revenue, certification or availability commitments.
