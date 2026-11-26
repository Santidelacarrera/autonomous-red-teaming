"""Durable mesh-defense state: incidents and an append-only, hash-chained audit, behind RLS.

``mesh_audit`` has SELECT and INSERT policies only: with forced row-level security the application
role can neither UPDATE nor DELETE an audit row (the chain stays append-only for the app).

Revision ID: 0006
Revises: 0005
Create Date: 2026-11-26
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op

revision: str = "0006"
down_revision: str | None = "0005"
branch_labels: Sequence[str] | str | None = None
depends_on: Sequence[str] | str | None = None

_SCOPE = (
    "current_setting('app.scope', true) = 'coordinator' OR "
    "(current_setting('app.scope', true) = 'tenant' AND "
    "organization_id = current_setting('app.organization_id', true))"
)


def upgrade() -> None:
    op.execute(
        """CREATE TABLE mesh_incidents (
  organization_id TEXT NOT NULL,
  incident_id UUID NOT NULL,
  state TEXT NOT NULL,
  body JSONB NOT NULL,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (organization_id, incident_id)
)"""
    )
    op.execute(
        """CREATE TABLE mesh_audit (
  organization_id TEXT NOT NULL,
  seq BIGINT NOT NULL CHECK (seq >= 0),
  hash TEXT NOT NULL,
  body JSONB NOT NULL,
  PRIMARY KEY (organization_id, seq)
)"""
    )
    op.execute(f"CREATE POLICY tenant_boundary ON mesh_incidents USING ({_SCOPE}) WITH CHECK ({_SCOPE})")
    op.execute(f"CREATE POLICY tenant_read ON mesh_audit FOR SELECT USING ({_SCOPE})")
    op.execute(f"CREATE POLICY tenant_append ON mesh_audit FOR INSERT WITH CHECK ({_SCOPE})")
    for table in ("mesh_incidents", "mesh_audit"):
        op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")


def downgrade() -> None:
    # Destructive: mesh incidents and their audit trail are lost. Disposable environments only.
    op.execute("DROP TABLE IF EXISTS mesh_audit CASCADE")
    op.execute("DROP TABLE IF EXISTS mesh_incidents CASCADE")
