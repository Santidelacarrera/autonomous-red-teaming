"""Tenant-scoped organization policies, teams, memberships and hashed invitations."""
from __future__ import annotations

from alembic import op

revision = "0012"
down_revision = "0011"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""CREATE TABLE control_plane_records (
      organization_id TEXT NOT NULL,
      kind TEXT NOT NULL CHECK(kind IN ('organization','team','member','invitation')),
      entity_id UUID NOT NULL, version BIGINT NOT NULL CHECK(version > 0),
      body JSONB NOT NULL CHECK(jsonb_typeof(body)='object' AND octet_length(body::text)<=8192),
      PRIMARY KEY(organization_id,kind,entity_id),
      CHECK ((body->>'version')::bigint IS NOT DISTINCT FROM version)
    )""")
    op.execute("""CREATE UNIQUE INDEX control_plane_subject ON control_plane_records
      (organization_id,(body->>'subject_hash')) WHERE kind='member'""")
    op.execute("""CREATE UNIQUE INDEX control_plane_invitation_token ON control_plane_records
      (organization_id,(body->>'token_sha256')) WHERE kind='invitation'""")
    op.execute("""CREATE POLICY tenant_records ON control_plane_records USING (
      current_setting('app.scope',true)='tenant' AND
      organization_id=current_setting('app.organization_id',true)) WITH CHECK (
      current_setting('app.scope',true)='tenant' AND
      organization_id=current_setting('app.organization_id',true))""")
    op.execute("ALTER TABLE control_plane_records ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE control_plane_records FORCE ROW LEVEL SECURITY")


def downgrade() -> None:
    op.execute("DROP TABLE control_plane_records")
