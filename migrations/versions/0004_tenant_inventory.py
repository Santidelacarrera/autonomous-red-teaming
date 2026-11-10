"""Durable tenant inventory (assets, relationships, findings) behind row-level security.

Every table is keyed by ``(organization_id, ...)`` so two tenants may even hold the same asset
UUID without ever touching each other's row, and relationships/findings reference their assets
through a *composite* foreign key: an organization cannot link to (or attach a finding to) an
asset it does not hold, and deleting an asset cascades inside that organization only.

Row-level security follows migration 0003, with one difference: the inventory store narrows its
own scope to ``tenant`` for every statement, so even the trusted coordinator pool is confined to a
single organization while it handles inventory (``WITH CHECK`` makes that apply to writes too).

Revision ID: 0004
Revises: 0003
Create Date: 2026-11-10
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op

revision: str = "0004"
down_revision: str | None = "0003"
branch_labels: Sequence[str] | str | None = None
depends_on: Sequence[str] | str | None = None

_TABLES = ("inventory_findings", "inventory_relationships", "inventory_assets")
_SCOPE = (
    "current_setting('app.scope', true) = 'coordinator' OR "
    "(current_setting('app.scope', true) = 'tenant' AND "
    "organization_id = current_setting('app.organization_id', true))"
)

_STATEMENTS = (
    """CREATE TABLE inventory_assets (
  organization_id TEXT NOT NULL,
  asset_id UUID NOT NULL,
  payload TEXT NOT NULL,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (organization_id, asset_id)
)""",
    """CREATE TABLE inventory_relationships (
  organization_id TEXT NOT NULL,
  source_asset_id UUID NOT NULL,
  target_asset_id UUID NOT NULL,
  relationship_type TEXT NOT NULL,
  payload TEXT NOT NULL,
  PRIMARY KEY (organization_id, source_asset_id, target_asset_id, relationship_type),
  FOREIGN KEY (organization_id, source_asset_id)
    REFERENCES inventory_assets (organization_id, asset_id) ON DELETE CASCADE,
  FOREIGN KEY (organization_id, target_asset_id)
    REFERENCES inventory_assets (organization_id, asset_id) ON DELETE CASCADE
)""",
    """CREATE TABLE inventory_findings (
  organization_id TEXT NOT NULL,
  finding_id UUID NOT NULL,
  asset_id UUID NOT NULL,
  payload TEXT NOT NULL,
  PRIMARY KEY (organization_id, finding_id),
  FOREIGN KEY (organization_id, asset_id)
    REFERENCES inventory_assets (organization_id, asset_id) ON DELETE CASCADE
)""",
    "CREATE INDEX ix_inventory_findings_asset ON inventory_findings (organization_id, asset_id)",
)


def upgrade() -> None:
    for statement in _STATEMENTS:
        op.execute(statement)
    for table in _TABLES:
        op.execute(f"CREATE POLICY tenant_boundary ON {table} USING ({_SCOPE}) WITH CHECK ({_SCOPE})")
        op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")


def downgrade() -> None:
    # Destructive; only for isolated/disposable environments (see docs/disaster-recovery.md).
    for table in _TABLES:
        op.execute(f"DROP TABLE IF EXISTS {table} CASCADE")
