"""Indexes for the bounded mesh reads: open incidents and most-recent-first listing.

Revision ID: 0007
Revises: 0006
Create Date: 2026-11-26
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op

revision: str = "0007"
down_revision: str | None = "0006"
branch_labels: Sequence[str] | str | None = None
depends_on: Sequence[str] | str | None = None


def upgrade() -> None:
    op.execute("CREATE INDEX ix_mesh_incidents_recent ON mesh_incidents (organization_id, updated_at DESC)")
    op.execute("CREATE INDEX ix_mesh_incidents_open ON mesh_incidents (organization_id) WHERE state <> 'CLOSED'")


def downgrade() -> None:
    op.execute("DROP INDEX IF EXISTS ix_mesh_incidents_open")
    op.execute("DROP INDEX IF EXISTS ix_mesh_incidents_recent")
