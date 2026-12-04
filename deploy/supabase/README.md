# Managed PostgreSQL on Supabase

art-sim runs on Supabase's managed PostgreSQL unchanged: same migrations, same forced row-level
security, same unprivileged application role. Verified 2026-11-29 on project `autonomous-red-teaming`
(ref `qukwetgervdcuguzqejm`, `sa-east-1`, PostgreSQL 17): the production API reports `/readiness`
`ok` on all ten checks, and real OIDC tokens are authenticated, authorized and tenant-isolated
end to end (`deploy/dev-idp/rehearse.sh` in external-database mode).

## What is provisioned

The table below records the **2026-11-29 deployment**, through migration 0007. It does
not describe the current repository head. Updating to migration 0011 requires an
owner-run migration followed by rerunning `provision.sql`; ordinary application roles
must have read-only access to replay tombstones/retention receipts and no DELETE on
security evidence. No update to that external deployment was performed in the MVP cycle.

| Piece | How |
|---|---|
| Schema 0001..0007 | `alembic upgrade head --sql` rendered and applied as the owner (`alembic_version` = `0007`) |
| Tenant boundary | 13 tables with `FORCE ROW LEVEL SECURITY`, 14 policies (identical to self-hosted) |
| Data API closed | `anon`, `authenticated` and `service_role` have **no** grants on art-sim tables, now or for future ones; `alembic_version` is RLS-deny-all |
| App role | `artsim_app`: login only, no superuser / bypassrls / createrole / createdb / replication, `statement_timeout` 30 s; password set as a SCRAM verifier ([provision.sql](provision.sql)) |
| TLS | client -> pooler verified (`sslmode=verify-full`) against [prod-ca-2021.crt](prod-ca-2021.crt), *Supabase Root 2021 CA*, SHA-256 `80:70:25:AD:50:D4:ED:21:9D:2C:9C:7D:29:9C:00:4F:82:4E:B0:0C:F7:F6:5A:FE:F6:07:D0:7B:72:E6:CA:FA` (compare with Dashboard -> Database -> SSL) |
| Security advisor | one INFO only: `alembic_version` has RLS without policies (intended) |

## Connecting

Use the **session** pooler (IPv4; the direct host is IPv6-only, and transaction pooling cannot keep
session state):

```
postgresql://artsim_app.<ref>:<password>@aws-0-sa-east-1.pooler.supabase.com:5432/postgres?sslmode=verify-full&sslrootcert=/run/db-ca/prod-ca-2021.crt
```

Supavisor drops custom startup parameters, so the coordinator scope is also declared with a session
`SET` on connect and in the reset query (`create_coordinator_pool`); a pool without it still fails
closed. The local password and DSN live only in `deploy/supabase/.secrets/` (git-ignored).

## Operating it

- **Migrations**: run `scripts/run_migrations.py upgrade head` with the owner DSN in
  `ART_MIGRATION_DATABASE_DSN` (owner password: Dashboard -> Database -> reset), then re-run
  `provision.sql` (idempotent). New tables get the grants automatically.
- **Rotate the app password**: generate a new one, compute its SCRAM verifier, re-run `provision.sql`
  with `-v app_verifier=...`, update the `ART_DATABASE_DSN` secret.
- **Free plan limits** (decide before real customers): the project pauses after a week without
  activity, has no point-in-time recovery, and shares a small connection pool (the override caps the
  API at 8). Production data needs a paid plan with PITR; that is a billing decision for the owner.
