"""Independent replicas serialize invitation acceptance and enforce database tenant scope."""
from __future__ import annotations

import asyncio

import pytest

from art_sim.adapters.postgres_control_plane import PostgresControlPlaneStore
from art_sim.adapters.postgres_store import create_coordinator_pool
from art_sim.api.security import DevelopmentHeaderAuthenticator
from art_sim.control_plane import (
    ControlPlaneConflict,
    ControlPlaneService,
    InvitationAccept,
    InvitationCreate,
    ProfileChange,
)

pytest_plugins = ["pg_role_plugin"]


async def test_invitation_race_restart_rls_and_stale_profile(rls_database: tuple[str, str]) -> None:
    first = await create_coordinator_pool(rls_database[1], min_size=1, max_size=3)
    second = await create_coordinator_pool(rls_database[1], min_size=1, max_size=3)
    auth = DevelopmentHeaderAuthenticator(enabled=True)
    owner = await auth.authenticate("Bearer development:admin:owner#acme")
    a = await auth.authenticate("Bearer development:viewer:one#acme")
    b = await auth.authenticate("Bearer development:viewer:two#acme")
    try:
        one, two = ControlPlaneService(PostgresControlPlaneStore(first)), ControlPlaneService(PostgresControlPlaneStore(second))
        await one.change_profile(owner, ProfileChange(display_name="Acme", expected_version=0, enforce_membership=True))
        issued = await one.invite("acme", InvitationCreate(role="viewer"))
        results = await asyncio.gather(one.accept(a, InvitationAccept(token=issued["token"])),
                                       two.accept(b, InvitationAccept(token=issued["token"])), return_exceptions=True)
        assert sum(isinstance(row, dict) for row in results) == 1
        assert sum(isinstance(row, ControlPlaneConflict) for row in results) == 1
        assert (await two.profile("acme"))["enforce_membership"] is True
        assert (await two.members("foreign"))["items"] == []
        with pytest.raises(ControlPlaneConflict):
            await two.change_profile(owner, ProfileChange(display_name="Stale", expected_version=0))
        async with first.acquire() as conn, conn.transaction():
            await conn.execute("SELECT set_config('app.scope','tenant',true),set_config('app.organization_id','foreign',true)")
            assert await conn.fetchval("SELECT count(*) FROM control_plane_records") == 0
        await first.close()
        assert len((await two.members("acme"))["items"]) == 2
    finally:
        await first.close()
        await second.close()
