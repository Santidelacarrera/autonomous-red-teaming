# Security evidence archive, retirement and recovery

The telemetry store has explicit row, retained-byte and replay-ledger limits. It fails
closed when capacity is reached; it does not silently discard old evidence. Use
`scripts/manage_security_retention.py` with a dedicated operator identity to archive and
retire eligible records. This CLI is separate from the general simulation retention job
and is not exposed through the API.

The default command is a **read-only plan**. Every command without `--apply` leaves
database rows and archive files unchanged. A plan still connects to PostgreSQL, checks
the dedicated identity, and holds the tenant transaction lock while taking its snapshot.
It is not an offline configuration checker; use the MVP preflight for that purpose.

## Provisioning boundary

Apply migrations through head as the schema owner, then provision a dedicated identity:

```bash
psql -v ON_ERROR_STOP=1 -d artsim \
  -v maintenance_role=artsim_security_maintenance \
  -v maintenance_password="$ART_SECURITY_MAINTENANCE_PASSWORD" \
  -f deploy/postgres/security-maintenance-role.sql
```

Run this only through protected operator tooling with the owner identity. No role or
external service is automatically provisioned by the application or CLI. Passwords must
come from the deployment's protected secret workflow; do not paste them into shell history.

The role is `NOSUPERUSER NOBYPASSRLS NOINHERIT NOCREATEDB NOCREATEROLE NOREPLICATION`,
owns no objects and has no role memberships. It receives:

| Tables | Allowed privileges |
| --- | --- |
| `security_events`, `security_detections`, `security_incidents` | SELECT, INSERT, DELETE |
| `security_replay_tombstones`, `security_retention_receipts` | SELECT, INSERT |
| `inventory_assets` | SELECT |

It receives no UPDATE, TRUNCATE, schema CREATE, broad default grants or sequence grants.
Effective unsafe PUBLIC grants cause provisioning to fail. The adapter checks effective
role attributes, ownership, permissions and forced RLS again before mutations. The API
identity has read access to the replay/receipt ledgers and never receives this DSN or the
maintenance adapter. Scope GUCs are guards for trusted code, not authentication tokens.

Inject the dedicated DSN only as **`ART_SECURITY_MAINTENANCE_DSN`** into the operator CLI
process. There is no DSN argument and no fallback to API, migration or worker credentials.
The pool uses the existing coordinator settings and bounded connection/command timeouts;
each operation switches to a transaction-local tenant scope under the same advisory lock
used by intake. Do not use a transaction-mode connection pooler.

## Commands and retention policy

Use the project environment or an installed package. In a Windows source checkout:

```powershell
$env:PYTHONPATH=(Resolve-Path src).Path
.\.venv\Scripts\python.exe scripts/manage_security_retention.py plan --organization customer-a --retention-days 90
```

The following examples assume the dedicated DSN is already securely injected. The parent
archive directory must already exist, be operator-owned, and have restrictive permissions
or Windows ACLs. Symlinks in the file path are rejected. This example directory is local;
choose a durable archive filesystem and backup policy for an external pilot.

```bash
# Read-only estimate; no file is created.
python scripts/manage_security_retention.py archive --organization customer-a \
  --retention-days 90 --archive /secure-archives/customer-a-20261204.json

# Export, verify and retire in the tenant-locked operation.
python scripts/manage_security_retention.py archive --organization customer-a \
  --retention-days 90 --archive /secure-archives/customer-a-20261204.json --apply

# Reuse a previously exported file after an interrupted operation; never overwrites it.
python scripts/manage_security_retention.py prune --organization customer-a \
  --archive /secure-archives/customer-a-20261204.json --apply

# Restore retired rows into the same database using its matching prune receipt.
python scripts/manage_security_retention.py restore --organization customer-a \
  --archive /secure-archives/customer-a-20261204.json --apply
```

`--retention-days` controls a newly built plan/archive, defaults to 90, and accepts 8–3650
days. An existing prune/restore file carries its own immutable cutoff and selection.
The minimum exceeds the seven-day intake window and its clock tolerance. Only sufficiently
old, explicitly closed incidents are eligible. Observations and detections needed by
retained cases remain protected, including observations that could invalidate a previous
verification. Resolved cases are not automatically treated as closed cases. The archived
snapshot includes the tenant context and dependencies required to check and recover the
retired selection; protect the whole file as confidential customer evidence.

Planning and existing-file dry runs report counts, cutoff and hashes; they do not claim
that a future apply will succeed. Apply rechecks the current snapshot, role, evidence,
limits, receipts and replay bindings. New intake or lifecycle changes after a plan can
invalidate its snapshot; take a new archive instead of forcing a stale selection.

## Archive durability and failure handling

`archive --apply` holds the tenant lock through snapshot, export verification and prune.
It writes a unique temporary regular file with POSIX mode **0600**, flushes and synchronizes
the file, atomically links the final name without overwrite, removes the temporary name,
and synchronizes the parent directory on POSIX. It then reopens the published file, compares
the exact bytes and decodes its hash, organization and selection before calling prune.
POSIX directory descriptors and no-follow opens prevent replacement symlinks from being
followed. Windows requires operator-controlled ancestry and an appropriate directory ACL;
POSIX modes do not represent Windows ACL protection. Filesystems lacking the required
atomic linking/synchronization capability fail rather than quietly relaxing publication.

The archive has explicit byte/row bounds and SHA-256 bindings. Its checksum is an integrity
check, not a digital signature or independent source authentication. A party able to rewrite
the complete file can recompute checksums; access control and protected backups remain
necessary. The CLI does not print evidence contents, arbitrary exception text, paths,
passwords or DSNs. It prints a success receipt only after the database transaction exits.

| Failure | Result and operator action |
| --- | --- |
| Output already exists | Refuse overwrite; retain the original file and make no deletion. Use prune with the verified existing file or choose a genuinely new archive name. |
| Write, fsync, reopen, integrity or tenant validation fails | Do not call prune. A published file may remain for inspection; do not infer successful retirement from its existence. |
| Snapshot changed or database transaction failed | Preserve the archive and fail the operation. Inspect protected transaction receipts and take a fresh plan; do not edit archive contents or DB lifecycle rows. |
| Commit outcome is uncertain after a connection interruption | CLI reports no confirmed success. Inspect the append-only receipt ledger in protected operator tooling before retrying. |
| Restore lacks its local prune receipt or conflicts with live evidence | Refuse restoration without overwriting live cases. Use the appropriate full disaster-recovery procedure for another database. |
| Ledger or restored-data capacity is reached | Fail closed. Review archive policy and capacity before another apply; tombstones and receipts are never silently erased. |

Prune records immutable event replay bindings and an append-only receipt in the same tenant
transaction as deletion. Restoring does not clear replay history and never updates live
incident versions. Restoration requires a matching local prune receipt for that archive;
it is a guarded reversal of a tenant retirement, not an import mechanism into a fresh
database. Full database, broker and audit-volume recovery remains a separate drill.

Confirmed retries are conservative and idempotent. A repeated prune must match its prior
receipt, immutable tombstone bindings and the recorded post-prune snapshot. A repeated
restore returns the original receipt only while its requested rows remain identical; it
does not consume another ledger entry or rewrite the original actor/time/counts. Different
live evidence or newer incident versions still conflict.

Legacy retained evidence above the 32 MiB intake budget can be archived/pruned within the
64 MiB snapshot archive bound to recover capacity. This exception permits retirement of
existing data; it does not raise the intake or restore budget. Restore remains limited
to 32 MiB and all row/replay/receipt limits. Intake continues to refuse new records while
the remaining live store is over budget.

## Verification and operational limits

The offline CLI/file suite covers default non-mutation for every command; exact reopening
before prune; existing-file refusal; unsafe tenant/hash/byte/file type; symlink paths;
partial export and commit failures; dedicated identity health failure cleanup; and redacted
argument/runtime errors. FIFO behavior is exercised on POSIX and skipped on Windows.
The PostgreSQL integration suite covers actual dedicated-role constraints, tenant locking,
retirement receipts and replay-protected restoration when a real test database is available.
An unavailable local service or skipped integration test is not evidence of a successful
deployment test.

Archive generation may briefly block intake for the selected tenant while its lock is held.
Run during an agreed maintenance window and monitor bounded command/lock timeouts. Validate
archive filesystem durability, permissions, customer retention requirements, backup restore,
capacity and actual RPO/RTO in the deployed environment. No production archive, prune,
restore, role provisioning or scheduled job is performed by adding these files.
