"""Database-enforced tenant boundary: row-level security on every operational table.

Closes the ``DS-RLS-POSTURE`` finding of the breach-and-attack simulation (docs/bas.md): until
this revision the only thing keeping tenants apart was an application filter on a value buried
in a JSON payload, so any code path that forgot the filter -- or any direct database access --
crossed tenants.

What this revision does
-----------------------
* promotes the tenant to a real, indexed column on ``simulation_runs``
  (``organization_id``, a stored generated column derived from the payload, so it can never
  disagree with the payload and needs no application change to populate);
* ``ENABLE`` and ``FORCE`` row-level security on all seven tables (``FORCE`` so the table owner
  is subject to the policies too; only a superuser or a ``BYPASSRLS`` role is exempt);
* one policy per table. A connection sees rows only when it declares a *scope*:

  - ``app.scope = 'coordinator'``: the trusted operational store (workers, lifecycle, retention).
    The store sets this in the connection *startup packet* (``server_settings``), so it survives
    ``RESET ALL`` when the pool recycles a connection and costs no extra round trip;
  - ``app.scope = 'tenant'`` + ``app.organization_id = '<org>'``: set transaction-locally by the
    store for tenant-facing listings, so even a missing ``WHERE`` cannot return another tenant;
  - anything else -- an ad-hoc ``psql`` session, a BI tool, a different service holding the same
    credentials, a SQL-injection payload that does not know the setting -- sees **zero rows**
    (fail closed).

Honest limits (also in docs/bas.md and docs/operational-store.md)
-----------------------------------------------------------------
* A PostgreSQL superuser or a ``BYPASSRLS`` role ignores row-level security entirely. The
  application must connect as an unprivileged role (see ``deploy/postgres/app-role.sql``).
* Code running inside the coordinator process holds the pool and is trusted; the policy defends
  every *other* path to the data and the tenant-facing query path, not a fully compromised
  coordinator.

Revision ID: 0003
Revises: 0002
Create Date: 2026-11-05
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op

revision: str = "0003"
down_revision: str | None = "0002"
branch_labels: Sequence[str] | str | None = None
depends_on: Sequence[str] | str | None = None

_COORDINATOR = "current_setting('app.scope', true) = 'coordinator'"
_TENANT = "current_setting('app.scope', true) = 'tenant'"

# Tables that hang off ``simulation_runs`` by ``run_id``: a row is visible to a tenant exactly
# when its parent run is (and the parent lookup is itself filtered by the run policy).
_CHILD_TABLES = (
    "workflow_checkpoints",
    "audit_events",
    "api_idempotency",
    "worker_leases",
    "simulation_results",
    "simulation_reviews",
)
_ALL_TABLES = ("simulation_runs", *_CHILD_TABLES)


def upgrade() -> None:
    op.execute(
        "ALTER TABLE simulation_runs ADD COLUMN IF NOT EXISTS organization_id TEXT "
        "GENERATED ALWAYS AS (COALESCE((payload::jsonb)->>'organization_id', 'default')) STORED"
    )
    op.execute(
        "CREATE INDEX IF NOT EXISTS ix_simulation_runs_organization_updated_at "
        "ON simulation_runs (organization_id, updated_at DESC)"
    )
    op.execute(
        "CREATE POLICY tenant_boundary ON simulation_runs "
        f"USING ({_COORDINATOR} OR ({_TENANT} AND "
        "organization_id = current_setting('app.organization_id', true))) "
        f"WITH CHECK ({_COORDINATOR})"
    )
    for table in _CHILD_TABLES:
        op.execute(
            f"CREATE POLICY tenant_boundary ON {table} "
            f"USING ({_COORDINATOR} OR ({_TENANT} AND EXISTS "
            f"(SELECT 1 FROM simulation_runs r WHERE r.run_id = {table}.run_id))) "
            f"WITH CHECK ({_COORDINATOR})"
        )
    for table in _ALL_TABLES:
        op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")


def downgrade() -> None:
    for table in reversed(_ALL_TABLES):
        op.execute(f"ALTER TABLE {table} NO FORCE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {table} DISABLE ROW LEVEL SECURITY")
        op.execute(f"DROP POLICY IF EXISTS tenant_boundary ON {table}")
    op.execute("DROP INDEX IF EXISTS ix_simulation_runs_organization_updated_at")
    op.execute("ALTER TABLE simulation_runs DROP COLUMN IF EXISTS organization_id")
