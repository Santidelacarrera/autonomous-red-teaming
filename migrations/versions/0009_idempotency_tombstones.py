"""Keep ``api_idempotency`` rows after retention purges their run (tombstones).

The usage ledger (``usage_events``) outlives purged runs, so a replay of an old Idempotency-Key would
find no key row, create a brand-new run and skip the charge (its event id already exists). Dropping the
foreign key lets the retention purge leave the key behind; a replay then finds a key whose run is gone
and is answered as a conflict instead of creating an uncharged run.

Revision ID: 0009
Revises: 0008
Create Date: 2026-12-03
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op

revision: str = "0009"
down_revision: str | None = "0008"
branch_labels: Sequence[str] | str | None = None
depends_on: Sequence[str] | str | None = None


def upgrade() -> None:
    op.execute("ALTER TABLE api_idempotency DROP CONSTRAINT IF EXISTS api_idempotency_run_id_fkey")


def downgrade() -> None:
    # Tombstones reference purged runs and would violate the restored foreign key. Row-level security is
    # forced on the table, so the migration declares the coordinator scope to see (and delete) them.
    op.execute("SET LOCAL app.scope = 'coordinator'")
    op.execute("DELETE FROM api_idempotency i WHERE NOT EXISTS (SELECT 1 FROM simulation_runs r WHERE r.run_id = i.run_id)")
    op.execute(
        "ALTER TABLE api_idempotency ADD CONSTRAINT api_idempotency_run_id_fkey "
        "FOREIGN KEY (run_id) REFERENCES simulation_runs(run_id)"
    )
