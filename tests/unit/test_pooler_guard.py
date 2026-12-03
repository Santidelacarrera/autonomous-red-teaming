"""The coordinator pool refuses a transaction-mode pooler before opening any connection."""

from __future__ import annotations

import pytest

from art_sim.adapters.postgres_store import create_coordinator_pool
from art_sim.domain.exceptions import ConfigurationError


@pytest.mark.parametrize(
    "dsn",
    [
        "postgresql://u:p@aws-0-eu.pooler.supabase.com:6543/postgres",
        "postgresql://u:p@host:5432/db?pgbouncer=true",
        "postgresql://u:p@host/db?sslmode=require&pgbouncer=TRUE",
    ],
)
async def test_transaction_pooler_dsn_is_refused(dsn: str) -> None:
    with pytest.raises(ConfigurationError, match="session pooler"):
        await create_coordinator_pool(dsn)


def test_session_pooler_and_direct_dsns_pass_the_guard() -> None:
    from art_sim.adapters.postgres_store import _refuse_transaction_pooler

    for dsn in ("postgresql://u:p@host:5432/db", "postgresql://u:p@host/db?pgbouncer=false", "host=h dbname=d"):
        _refuse_transaction_pooler(dsn)
