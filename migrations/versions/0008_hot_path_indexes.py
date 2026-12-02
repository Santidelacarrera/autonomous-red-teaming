"""Indexes for hot paths: audit replay per run, idempotency purge per run, inventory cascade on target.

- ``audit_events (run_id, sequence)``: ``list_events`` filters by run and orders by sequence.
- ``api_idempotency (run_id)``: the retention purge deletes by run and the FK check scans it.
- ``inventory_relationships (organization_id, target_asset_id)``: the primary key only leads with the
  source asset, so ``DELETE inventory_assets`` (ON DELETE CASCADE via the target FK) scanned the table.

CREATE INDEX CONCURRENTLY cannot run inside a transaction, hence the autocommit block.

Revision ID: 0008
Revises: 0007
Create Date: 2026-12-02
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op

revision: str = "0008"
down_revision: str | None = "0007"
branch_labels: Sequence[str] | str | None = None
depends_on: Sequence[str] | str | None = None

_INDEXES = (
    ("ix_audit_events_run_seq", "audit_events (run_id, sequence)"),
    ("ix_api_idempotency_run_id", "api_idempotency (run_id)"),
    ("ix_inventory_rel_target", "inventory_relationships (organization_id, target_asset_id)"),
)


def upgrade() -> None:
    with op.get_context().autocommit_block():
        for name, target in _INDEXES:
            op.execute(f"CREATE INDEX CONCURRENTLY IF NOT EXISTS {name} ON {target}")


def downgrade() -> None:
    with op.get_context().autocommit_block():
        for name, _ in reversed(_INDEXES):
            op.execute(f"DROP INDEX CONCURRENTLY IF EXISTS {name}")
