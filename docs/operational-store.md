# Operational store contract

`OperationalStore` is an asynchronous provider-neutral port. It owns run creation,
idempotency, lifecycle CAS, approvals, cancellation, leases, fencing, audit, and immutable
results. Application services and workers do not issue SQL directly.

## Capabilities

| Capability | Meaning |
| --- | --- |
| `SINGLE_NODE` | Development or one-node coordination only. |
| `SERVER_GRADE` | Shared transactional coordination for independent API and worker replicas. |

`SqliteOperationalStore` explicitly declares `SINGLE_NODE`. `ServerOperationalStore` is
the protocol for a future PostgreSQL or equivalent adapter; no fake PostgreSQL adapter is
provided. Production composition accepts only `SERVER_GRADE`.

## Required server transaction semantics

A conforming server adapter must provide:

- unique idempotency keys and run IDs;
- row-level or equivalent serialized claim CAS;
- database-clock lease expiry and monotonically increasing fencing tokens;
- conditional writes matching run, owner, token, and live lease;
- atomic result insert plus transition to `SUCCEEDED`;
- immutable result uniqueness by `run_id`;
- approval and cancellation CAS;
- append-only audit evidence;
- rollback on version, run, ownership, or artifact conflicts.

The current SQLite schema migration adds fencing generation while preserving prior lease
attempts. SQLite WAL is not represented as safe for multiple hosts or regions.

## Tenant boundary (row-level security)

On PostgreSQL the tenant boundary is enforced by the database as well as by the application
(migration `0003`, closes BAS finding `DS-RLS-POSTURE`). Operating rules:

1. **Run migrations as the schema owner, run the application as an unprivileged role.** A superuser
   or `BYPASSRLS` role ignores every policy. Create the role with
   `deploy/postgres/app-role.sql` (idempotent; it aborts if the role ends up privileged).
2. **Build every pool with `create_coordinator_pool()`**. It declares the scope in the startup
   packet and, because poolers (Supavisor, PgBouncer, RDS Proxy) drop custom startup parameters,
   also with a session `SET` on connect and inside asyncpg's release reset query (no extra round
   trip). Behind a pooler use *session* mode. `PostgresOperationalStore.health_check()` fails
   closed otherwise, so readiness goes red instead of the store silently seeing no rows. Managed
   Supabase: `deploy/supabase/README.md`.
3. `PostgresOperationalStore.initialize()` issues no DDL when the tables already exist, so the
   application role needs no `CREATE` right.
4. Backups must preserve the policies; `scripts/backup_restore_drill.sh` asserts 7/7 forced tables
   and 7 policies after a restore.
