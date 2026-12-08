"""Durable provider bindings, reconciled state and immutable webhook receipts.

Revision ID: 0013
Revises: 0012
"""
from __future__ import annotations

from collections.abc import Sequence

from alembic import op

revision: str = "0013"
down_revision: str | None = "0012"
branch_labels: Sequence[str] | str | None = None
depends_on: Sequence[str] | str | None = None

_SCOPE = "current_setting('app.scope', true)='tenant' AND organization_id=current_setting('app.organization_id',true)"


def upgrade() -> None:
    op.execute("""CREATE TABLE billing_accounts (
        organization_id TEXT PRIMARY KEY, livemode BOOLEAN NOT NULL,
        customer_id TEXT NOT NULL CHECK(customer_id ~ '^cus_[A-Za-z0-9]{1,128}$'),
        subscription_id TEXT NOT NULL CHECK(subscription_id ~ '^sub_[A-Za-z0-9]{1,128}$'),
        body JSONB NOT NULL CHECK(jsonb_typeof(body)='object'),
        UNIQUE(livemode,customer_id), UNIQUE(livemode,subscription_id),
        CHECK((body->>'livemode')::boolean IS NOT DISTINCT FROM livemode),
        CHECK((body->'binding'->>'customer_id') IS NOT DISTINCT FROM customer_id),
        CHECK((body->'binding'->>'subscription_id') IS NOT DISTINCT FROM subscription_id)
    )""")
    op.execute("""CREATE TABLE billing_event_receipts (
        organization_id TEXT NOT NULL REFERENCES billing_accounts(organization_id),
        event_id TEXT NOT NULL CHECK(event_id ~ '^evt_[A-Za-z0-9]{1,128}$'),
        content_sha256 TEXT NOT NULL CHECK(content_sha256 ~ '^[0-9a-f]{64}$'),
        event_type TEXT NOT NULL CHECK(length(event_type) BETWEEN 1 AND 128),
        received_at TIMESTAMPTZ NOT NULL, PRIMARY KEY(organization_id,event_id)
    )""")
    for table in ("billing_accounts", "billing_event_receipts"):
        op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")
        op.execute(f"CREATE POLICY tenant_read ON {table} FOR SELECT USING ({_SCOPE})")
        op.execute(f"CREATE POLICY tenant_append ON {table} FOR INSERT WITH CHECK ({_SCOPE})")
    op.execute(f"CREATE POLICY tenant_update ON billing_accounts FOR UPDATE USING ({_SCOPE}) WITH CHECK ({_SCOPE})")
    # Receipts have no UPDATE/DELETE policy, even under blanket future-table grants.


def downgrade() -> None:
    op.execute("DROP TABLE billing_event_receipts")
    op.execute("DROP TABLE billing_accounts")
