"""Tenant-scoped recurring jobs and notification outbox.

Revision ID: 0014
Revises: 0013
"""
from __future__ import annotations

from collections.abc import Sequence

from alembic import op

revision: str = "0014"
down_revision: str | None = "0013"
branch_labels: Sequence[str] | str | None = None
depends_on: Sequence[str] | str | None = None


def upgrade() -> None:
    op.execute("""CREATE TABLE automation_jobs (
      organization_id TEXT NOT NULL, job_id UUID NOT NULL,
      kind TEXT NOT NULL CHECK(kind IN ('schedule','notification')),
      due TIMESTAMPTZ NOT NULL, enabled BOOLEAN NOT NULL, version BIGINT NOT NULL CHECK(version>0),
      body JSONB NOT NULL CHECK(jsonb_typeof(body)='object'),
      lease_token UUID, lease_until TIMESTAMPTZ,
      PRIMARY KEY(organization_id,job_id),
      CHECK ((body->>'job_id')::uuid IS NOT DISTINCT FROM job_id),
      CHECK ((body->>'kind') IS NOT DISTINCT FROM kind),
      CHECK ((body->>'version')::bigint IS NOT DISTINCT FROM version),
      CHECK ((body->>'enabled')::boolean IS NOT DISTINCT FROM enabled),
      CHECK ((lease_token IS NULL) = (lease_until IS NULL))
    )""")
    scope = "current_setting('app.scope',true)='tenant' AND organization_id=current_setting('app.organization_id',true)"
    op.execute(f"CREATE POLICY tenant_jobs ON automation_jobs USING({scope}) WITH CHECK({scope})")
    op.execute("ALTER TABLE automation_jobs ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE automation_jobs FORCE ROW LEVEL SECURITY")
    op.execute("CREATE INDEX ix_automation_due ON automation_jobs(organization_id,kind,due) WHERE enabled")


def downgrade() -> None:
    op.execute("DROP TABLE automation_jobs")
