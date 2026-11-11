"""Durable, transactional usage ledger for plan metering, behind row-level security.

One row per idempotent usage event, unique per ``(organization_id, event_id)`` so a replayed
request can never be charged twice, even across replicas. The store narrows its own connection to
the ``tenant`` scope of one organization for every statement (as the inventory store does), so a
bug that passed the wrong organization still could not read or write another tenant's usage.

Revision ID: 0005
Revises: 0004
Create Date: 2026-11-10
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op

revision: str = "0005"
down_revision: str | None = "0004"
branch_labels: Sequence[str] | str | None = None
depends_on: Sequence[str] | str | None = None

_SCOPE = (
    "current_setting('app.scope', true) = 'coordinator' OR "
    "(current_setting('app.scope', true) = 'tenant' AND "
    "organization_id = current_setting('app.organization_id', true))"
)


def upgrade() -> None:
    op.execute(
        """CREATE TABLE usage_events (
  organization_id TEXT NOT NULL,
  event_id TEXT NOT NULL,
  metric TEXT NOT NULL,
  quantity INTEGER NOT NULL CHECK (quantity > 0),
  occurred_at TIMESTAMPTZ NOT NULL,
  PRIMARY KEY (organization_id, event_id)
)"""
    )
    op.execute("CREATE INDEX ix_usage_events_window ON usage_events (organization_id, metric, occurred_at)")
    op.execute(f"CREATE POLICY tenant_boundary ON usage_events USING ({_SCOPE}) WITH CHECK ({_SCOPE})")
    op.execute("ALTER TABLE usage_events ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE usage_events FORCE ROW LEVEL SECURITY")


def downgrade() -> None:
    # Destructive: usage history is lost. Only for isolated/disposable environments.
    op.execute("DROP TABLE IF EXISTS usage_events CASCADE")
