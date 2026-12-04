# MVP operational review, cycles 16–19

These cycles improve a controlled pilot. Static checks do not establish profitability,
an independent security certification, service availability or a measured recovery target.
No cloud account, identity provider, production deployment or paid service was changed.

## Cycle 16 — local startup contract

**Finding:** an operator could only discover many incomplete deployment settings by
starting production composition, potentially opening connections before receiving useful
diagnostics. A valid example file also does not prove an operational deployment.

**Change:** `scripts/check_mvp_readiness.py` validates the existing startup configuration
models offline. It reports all missing required setting names, supported implemented
providers, security policy, approval lifetime, database pool and broker bounds, retention
budgets and required runtime endpoints. MFA for sensitive actions is an explicit pilot
baseline, stricter than the optional runtime setting. Optional billing paths must be paired.

The checker builds no external adapters, loads no secret values, writes no files, sends no
requests and leaves process configuration unchanged. Reports contain fixed diagnostic text
and setting names, never environment values or validation exception messages. This includes
malformed URLs containing credentials and invalid numeric values containing arbitrary text.

With the environment already injected by the operator, run from the repository root:

```powershell
$env:PYTHONPATH=(Resolve-Path src).Path
.\.venv\Scripts\python.exe scripts/check_mvp_readiness.py --profile production --format text
.\.venv\Scripts\python.exe scripts/check_mvp_readiness.py --profile production --check-files
```

For an installed Linux environment:

```bash
python scripts/check_mvp_readiness.py --profile production --check-files
```

The script deliberately does not source `.env` files. Configure at least the production
example settings plus `ART_RATE_LIMIT_ENDPOINT`, `ART_OTLP_ENDPOINT` and, for mounted
secrets, `ART_SECRETS_DIR`. Use real deployment references rather than example hostnames.
AWS Secrets Manager requires a region; Vault requires an HTTPS address and a credential.
Their permissions and secret validity cannot be established offline.

Exit **0** means `configuration_valid=true` for the selected profile. Exit **2** means
configuration failed. Every report states `validation_scope=static`, `network_checked=false`
and `production_ready=false`; unverified items remain explicit even after a successful check.
`--profile development` supports checking an isolated demonstration and reports its boundary.

## Cycle 17 — deployment secrets and evidence boundaries

**Finding:** the mounted-secret adapter required resolved files to be immediate children
of the mount. Standard Kubernetes secret projection resolves `KEY -> ..data/KEY ->
..generation/KEY`, which therefore failed despite remaining within the intended mount.

**Change:** accept resolved regular files nested within the configured mount, while keeping
strict secret-name validation and rejecting external targets. Reads are bounded to 65,536
bytes, decoded as UTF-8 and performed outside the event loop. POSIX reads pin directory
descriptors and refuse replacement symlinks during traversal, preventing a resolution/open
race from escaping the mount. Unsupported platforms revalidate the resolved target and
file identity; the mount and its parents must remain operator-controlled. This fallback is
not a sandbox against an attacker who can rewrite filesystem ancestry.

Projected rotation preserves the existing deliberate cache contract: reads keep cached
values until `reload` succeeds; a partially failed reload preserves all previous values.
Old-generation removal can fail closed during a concurrent read; retry after projection
settles instead of following an untrusted replacement. Operators must arrange cache reload
or process rollout as part of rotation.

`--check-files` examines only mount/file metadata: existence, containment, regular-file
type and byte budget. It does not verify signing-key strength, database credentials, broker
credentials, encoding or file contents, and a metadata check is a point-in-time observation.
The runtime adapter performs the authoritative bounded read and secret-specific startup
validation. The default preflight performs no filesystem inspection.

## Cycle 18 — recovery isolation and CI privilege

**Findings:** the recovery drill reused fixed resource names, cleanup could remove resources
not created by a failed invocation, source/recovery PostgreSQL ports bound all interfaces,
and the RLS assertion expected obsolete fixed table/policy counts. Some `psql` failures
could also continue to later steps without `ON_ERROR_STOP`.

**Changes:** each drill uses random names and removes only immutable IDs returned by its
own create operations. The source gets an ephemeral localhost-only port; recovery publishes
no port. Temporary backup permissions use `umask 077`. Every `psql` invocation stops on SQL
failure. Table fingerprints include every public table, including subsequent security and
retention migrations. Both source and restored application tables must have forced RLS and
policies; complete policy definitions must match, rather than merely their number.

The manual npm maintenance workflow defaults to read permission. Only the existing bump
job receives the write permission needed for its final authenticated lockfile push; pinned
actions, input validation, disabled install scripts and audit gates remain in place.

The recovery script creates disposable Docker resources and performs a destructive failure
only against its own source container. Run `bash scripts/backup_restore_drill.sh` with an
active local Docker engine or use the existing disaster-recovery workflow. This is a
database restore drill; it does not certify provider backups, audit-volume recovery,
broker recovery, production RPO/RTO, or arbitrary application-role restoration. Recreate
and verify the least-privilege role and grants after a real restore.

## Cycle 19 — negative tests and pilot acceptance

**Implemented tests:** valid static configuration remains distinct from readiness; all
missing keys are listed; unsupported providers, unsafe URL authorities, CORS, invalid MFA,
TLS, retention, pool, request and approval limits fail closed. JSON and text reports redact
credentials and malformed input. Offline mode cannot call network resolution or inspect
files; optional metadata mode cannot load secret contents. A repaired configuration succeeds
without stale results or environment mutation. Mounted-file tests cover projected rotation,
external/looping/replaced symlinks, directories, invalid UTF-8, byte bounds and atomic reload
failure. Three real Bash tests replace Docker with a local stub and prove cleanup behavior
after network creation, container creation and migration failures, without opening services.

Validation performed on Windows with Python from `.venv` and `PYTHONPATH=src`: the targeted
preflight, mounted-secret and Bash recovery failure suites pass; FIFO rejection is skipped
on Windows because `os.mkfifo` is unavailable. Windows projection rotation uses an explicit
unlink because Windows cannot atomically replace a directory symlink. Linux CI exercises the
actual atomic `..data` replacement and FIFO/nonblocking rejection. Scoped Ruff and strict
mypy checks pass; Git Bash parses the recovery script successfully. A real Docker-backed
restore was not executed locally: the Docker engine pipe is absent in this environment.

Before accepting an external pilot, collect deployment evidence for these remaining checks:

1. Apply migrations to **head** with the isolated owner identity; reapply application-role
   grants and start API/workers with the unprivileged application identity.
2. Verify authenticated readiness, valid OIDC issuer/audience/JWKS rotation, tenant-scoped
   authorization, real IdP MFA semantics and shared cross-replica token revocation.
3. Verify TLS, actual proxy count, CORS origins, private database/Redis/OTLP networking and
   every worker's broker connectivity. Static URL syntax does not prove endpoint ownership.
4. Store API and worker audit files on durable, independent writable paths. Exercise archive
   and retention against disposable expired evidence and inspect resulting receipts.
5. Restore representative production-shaped database and evidence backups in isolation;
   verify RLS, application-role permissions, hashes, replay protection and resumed work.
   Record measured RPO/RTO, environment, image digest and schema revision with the receipt.
6. Run the authorized user journey with actual pilot identities and demonstrate useful
   findings, review/approval, incident resolution, reports and the selected commercial plan.

An offline success cannot replace these receipts. Pricing, customer acquisition and unit
economics must be validated with actual customer usage and costs; no profitability claim
is inferred from passing tests or a configuration report.
