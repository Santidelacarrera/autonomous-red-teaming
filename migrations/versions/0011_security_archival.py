"""Bounded evidence storage, immutable replay bindings and maintenance receipts.

Revision ID: 0011
Revises: 0010
"""
from __future__ import annotations

from collections.abc import Sequence

from alembic import op

revision: str = "0011"
down_revision: str | None = "0010"
branch_labels: Sequence[str] | str | None = None
depends_on: Sequence[str] | str | None = None

_SCOPE = "current_setting('app.scope', true) = 'tenant' AND organization_id = current_setting('app.organization_id', true)"
_MAINTENANCE = "current_setting('app.security_maintenance', true) = 'archived' AND has_table_privilege(current_user, 'public.security_events', 'DELETE')"
_EVIDENCE = ("security_events", "security_detections", "security_incidents")


def upgrade() -> None:
    op.execute("""CREATE TABLE security_replay_tombstones (
        organization_id TEXT NOT NULL, event_id UUID NOT NULL, collector_id TEXT NOT NULL,
        content_sha256 TEXT NOT NULL CHECK (content_sha256 ~ '^[0-9a-f]{64}$'),
        archived_at TIMESTAMPTZ NOT NULL, PRIMARY KEY (organization_id,event_id)
    )""")
    op.execute("""CREATE TABLE security_retention_receipts (
        organization_id TEXT NOT NULL, receipt_id UUID NOT NULL,
        action TEXT NOT NULL CHECK (action IN ('prune','restore')),
        archive_sha256 TEXT NOT NULL CHECK (archive_sha256 ~ '^[0-9a-f]{64}$'),
        recorded_at TIMESTAMPTZ NOT NULL, body JSONB NOT NULL CHECK (jsonb_typeof(body) = 'object'),
        PRIMARY KEY (organization_id,receipt_id),
        CHECK (((body->>'receipt_id')::uuid) IS NOT DISTINCT FROM receipt_id),
        CHECK ((body->>'archive_sha256') IS NOT DISTINCT FROM archive_sha256),
        CHECK ((body->>'action') IS NOT DISTINCT FROM action)
    )""")
    for table in ("security_replay_tombstones", "security_retention_receipts"):
        op.execute(f"CREATE POLICY tenant_read ON {table} FOR SELECT USING ({_SCOPE})")
        op.execute(f"CREATE POLICY maintenance_append ON {table} FOR INSERT WITH CHECK ({_SCOPE} AND {_MAINTENANCE})")
        op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")
    for table in _EVIDENCE:
        op.execute(f"ALTER TABLE {table} ADD COLUMN payload_bytes BIGINT GENERATED ALWAYS AS (octet_length(body::text)) STORED")
        op.execute(f"CREATE POLICY archived_retention_delete ON {table} FOR DELETE USING ({_SCOPE} AND {_MAINTENANCE})")
    op.execute("DROP POLICY tenant_append ON security_events")
    op.execute(f"""CREATE POLICY tenant_append ON security_events FOR INSERT WITH CHECK (
        {_SCOPE} AND (
          NOT EXISTS (SELECT 1 FROM security_replay_tombstones t
                      WHERE t.organization_id=security_events.organization_id AND t.event_id=security_events.event_id)
          OR ({_MAINTENANCE})
        ))""")
    op.execute("CREATE INDEX ix_security_receipts_archive ON security_retention_receipts (organization_id,archive_sha256,action,recorded_at DESC)")


def downgrade() -> None:
    op.execute("DROP POLICY tenant_append ON security_events")
    op.execute(f"CREATE POLICY tenant_append ON security_events FOR INSERT WITH CHECK ({_SCOPE})")
    for table in reversed(_EVIDENCE):
        op.execute(f"DROP POLICY archived_retention_delete ON {table}")
        op.execute(f"ALTER TABLE {table} DROP COLUMN payload_bytes")
    op.execute("DROP TABLE security_retention_receipts")
    op.execute("DROP TABLE security_replay_tombstones")
