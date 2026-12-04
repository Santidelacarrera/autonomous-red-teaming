"""Tenant-scoped security observations, immutable detections and versioned incidents.

Scope GUCs defend missing tenant filters within trusted application code. They are
not credentials or an authorization barrier against arbitrary SQL access.

Revision ID: 0010
Revises: 0009
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op

revision: str = "0010"
down_revision: str | None = "0009"
branch_labels: Sequence[str] | str | None = None
depends_on: Sequence[str] | str | None = None

_SCOPE = (
    "current_setting('app.scope', true) = 'tenant' AND "
    "organization_id = current_setting('app.organization_id', true)"
)
_TABLES = ("security_events", "security_detections", "security_incidents")


def upgrade() -> None:
    op.execute("""CREATE TABLE security_events (
        organization_id TEXT NOT NULL,
        event_id UUID NOT NULL,
        asset_id UUID NOT NULL,
        collector_id TEXT NOT NULL,
        occurred_at TIMESTAMPTZ NOT NULL,
        received_at TIMESTAMPTZ NOT NULL,
        content_sha256 TEXT NOT NULL CHECK (content_sha256 ~ '^[0-9a-f]{64}$'),
        body JSONB NOT NULL CHECK (jsonb_typeof(body) = 'object'),
        PRIMARY KEY (organization_id, event_id),
        FOREIGN KEY (organization_id, asset_id)
            REFERENCES inventory_assets (organization_id, asset_id) ON DELETE RESTRICT,
        CHECK (((body->'event'->>'event_id')::uuid) IS NOT DISTINCT FROM event_id),
        CHECK (((body->'event'->>'asset_id')::uuid) IS NOT DISTINCT FROM asset_id),
        CHECK ((body->>'content_sha256') IS NOT DISTINCT FROM content_sha256),
        CHECK ((body->>'collector_id') IS NOT DISTINCT FROM collector_id)
    )""")
    op.execute("""CREATE TABLE security_detections (
        organization_id TEXT NOT NULL,
        detection_id UUID NOT NULL,
        asset_id UUID NOT NULL,
        collector_id TEXT NOT NULL,
        observed_at TIMESTAMPTZ NOT NULL,
        body JSONB NOT NULL CHECK (jsonb_typeof(body) = 'object'),
        PRIMARY KEY (organization_id, detection_id),
        FOREIGN KEY (organization_id, asset_id)
            REFERENCES inventory_assets (organization_id, asset_id) ON DELETE RESTRICT,
        CHECK (((body->>'detection_id')::uuid) IS NOT DISTINCT FROM detection_id),
        CHECK (((body->>'asset_id')::uuid) IS NOT DISTINCT FROM asset_id),
        CHECK ((body->>'collector_id') IS NOT DISTINCT FROM collector_id)
    )""")
    op.execute("""CREATE TABLE security_incidents (
        organization_id TEXT NOT NULL,
        incident_id UUID NOT NULL,
        asset_id UUID NOT NULL,
        collector_id TEXT NOT NULL,
        source TEXT NOT NULL,
        status TEXT NOT NULL CHECK (status IN ('open','investigating','resolved','closed')),
        version BIGINT NOT NULL CHECK (version >= 1),
        created_at TIMESTAMPTZ NOT NULL,
        updated_at TIMESTAMPTZ NOT NULL,
        body JSONB NOT NULL CHECK (jsonb_typeof(body) = 'object'),
        PRIMARY KEY (organization_id, incident_id),
        FOREIGN KEY (organization_id, asset_id)
            REFERENCES inventory_assets (organization_id, asset_id) ON DELETE RESTRICT,
        CHECK (((body->>'incident_id')::uuid) IS NOT DISTINCT FROM incident_id),
        CHECK (((body->>'asset_id')::uuid) IS NOT DISTINCT FROM asset_id),
        CHECK ((body->>'source') IS NOT DISTINCT FROM source),
        CHECK ((body->>'collector_id') IS NOT DISTINCT FROM collector_id),
        CHECK ((body->>'status') IS NOT DISTINCT FROM status),
        CHECK (((body->>'version')::bigint) IS NOT DISTINCT FROM version)
    )""")
    for table in _TABLES:
        op.execute(f"CREATE POLICY tenant_read ON {table} FOR SELECT USING ({_SCOPE})")
        op.execute(f"CREATE POLICY tenant_append ON {table} FOR INSERT WITH CHECK ({_SCOPE})")
        if table == "security_incidents":
            op.execute(f"CREATE POLICY tenant_update ON {table} FOR UPDATE USING ({_SCOPE}) WITH CHECK ({_SCOPE})")
        op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")
    op.execute("CREATE INDEX ix_security_events_asset_time ON security_events (organization_id, asset_id, occurred_at DESC, event_id)")
    op.execute("CREATE INDEX ix_security_detections_asset_time ON security_detections (organization_id, asset_id, observed_at DESC, detection_id)")
    op.execute("CREATE INDEX ix_security_incidents_status_time ON security_incidents (organization_id, status, updated_at DESC, incident_id)")


def downgrade() -> None:
    # Destructive for retained security evidence; migration owners decide when to run it.
    for table in reversed(_TABLES):
        op.execute(f"DROP TABLE IF EXISTS {table}")
