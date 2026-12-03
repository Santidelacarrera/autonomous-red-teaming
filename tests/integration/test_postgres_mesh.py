"""PostgreSQL mesh store against a real server, as an unprivileged role under row-level security."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncGenerator
from datetime import UTC, datetime, timedelta
from typing import Any

import asyncpg
import pytest

from art_sim.adapters.postgres_mesh import PostgresMeshStore
from art_sim.adapters.postgres_store import create_coordinator_pool
from art_sim.mesh.lab import LAB_ASSET, lab_orchestrator
from art_sim.mesh.models import IncidentState
from art_sim.mesh.orchestrator import InvalidIncidentState
from art_sim.mesh.service import MeshService
from art_sim.mesh.store import MeshStoreError

pytest_plugins = ["pg_role_plugin"]

NOW = datetime.now(UTC)


@pytest.fixture
async def pools(rls_database: tuple[str, str]) -> AsyncGenerator[tuple[asyncpg.Pool, asyncpg.Pool]]:
    a = await create_coordinator_pool(rls_database[1], min_size=1, max_size=6)  # two pools = two replicas
    b = await create_coordinator_pool(rls_database[1], min_size=1, max_size=6)
    try:
        yield a, b
    finally:
        await a.close()
        await b.close()


async def test_incidents_survive_a_restart_and_the_audit_chain_verifies(pools: tuple[asyncpg.Pool, asyncpg.Pool]) -> None:
    store = PostgresMeshStore(pools[0])
    await store.health_check()
    first = MeshService(store, lab_orchestrator)
    created = await first.scan("acme", LAB_ASSET, NOW)
    assert {i.state for i in created} == {IncidentState.VERIFIED, IncidentState.AWAITING_APPROVAL, IncidentState.BLOCKED}

    second = MeshService(PostgresMeshStore(pools[1]), lab_orchestrator)  # another replica, fresh memory
    reloaded, total = await second.incidents("acme")
    assert total == 3
    assert {i.incident_id for i in reloaded} == {i.incident_id for i in created}
    audit = await second.audit("acme", 1000)
    assert audit["intact"] is True and audit["total"] > 20
    assert await second.scan("acme", LAB_ASSET, NOW) == []  # dedup holds across replicas


async def test_tenants_cannot_read_or_write_each_other(
    pools: tuple[asyncpg.Pool, asyncpg.Pool], rls_database: tuple[str, str]
) -> None:
    service = MeshService(PostgresMeshStore(pools[0]), lab_orchestrator)
    (a, *_) = await service.scan("acme", LAB_ASSET, NOW)
    assert await service.incidents("globex") == ([], 0)
    assert (await service.audit("globex", 10))["total"] == 0
    conn = await asyncpg.connect(rls_database[1])  # the application role with no tenant scope at all
    try:
        assert await conn.fetchval("SELECT count(*) FROM mesh_incidents") == 0  # no scope: nothing visible
        with pytest.raises(asyncpg.PostgresError):
            await conn.execute("INSERT INTO mesh_incidents VALUES ('acme', gen_random_uuid(), 'X', '{}', now())")
        async with conn.transaction():
            await conn.execute("SELECT set_config('app.scope','tenant',true), set_config('app.organization_id','globex',true)")
            assert await conn.fetchval("SELECT count(*) FROM mesh_incidents") == 0  # acme rows invisible to globex
    finally:
        await conn.close()
    store = PostgresMeshStore(pools[0])
    with pytest.raises(MeshStoreError):
        await store.commit("globex", [a], [])  # an incident of another tenant is refused by the store


async def test_audit_rows_are_append_only_for_the_application_role(pools: tuple[asyncpg.Pool, asyncpg.Pool]) -> None:
    service = MeshService(PostgresMeshStore(pools[0]), lab_orchestrator)
    await service.scan("acme", LAB_ASSET, NOW)
    async with pools[0].acquire() as conn, conn.transaction():
        await conn.execute("SELECT set_config('app.scope','tenant',true), set_config('app.organization_id','acme',true)")
        assert await conn.execute("UPDATE mesh_audit SET hash = 'forged' WHERE seq = 0") == "UPDATE 0"
        assert await conn.execute("DELETE FROM mesh_audit WHERE seq = 0") == "DELETE 0"
        with pytest.raises(asyncpg.PostgresError):  # a forked or replayed sequence number is rejected
            await conn.execute("INSERT INTO mesh_audit VALUES ('acme', 0, 'x', '{}')")
    assert (await service.audit("acme", 10))["intact"] is True


async def test_concurrent_approvals_across_replicas_apply_the_change_once(pools: tuple[asyncpg.Pool, asyncpg.Pool]) -> None:
    a = MeshService(PostgresMeshStore(pools[0]), lab_orchestrator)
    b = MeshService(PostgresMeshStore(pools[1]), lab_orchestrator)
    created = await a.scan("acme", LAB_ASSET, NOW)
    tls = next(i for i in created if i.state is IncidentState.AWAITING_APPROVAL)
    assert tls.artifact
    sha = tls.artifact.sha256
    results = await asyncio.gather(
        *[s.approve("acme", tls.incident_id, f"user{n}", sha, NOW + timedelta(seconds=1)) for n, s in enumerate((a, b, a, b))],
        return_exceptions=True,
    )
    final = await a.incident("acme", tls.incident_id)
    assert final.state is IncidentState.VERIFIED
    audit = await a.audit("acme", 1000)
    assert audit["intact"] is True
    applied = [e["event"]["artifact"] for e in audit["events"] if e["event"]["type"] == "execution.executed"]
    # Two artifacts exist (the automatic LAB-PUBLIC fix and the approved LAB-TLS fix); each ran exactly once
    # despite four racing approvals from two replicas, and the stored chain has no fork.
    assert len(applied) == 2 and len(set(applied)) == 2
    assert tls.artifact.sha256 in applied
    # exactly one approval wins; the others are told the incident is no longer awaiting approval
    assert sum(1 for r in results if not isinstance(r, BaseException)) == 1
    assert all(isinstance(r, InvalidIncidentState) for r in results if isinstance(r, BaseException))


async def test_tiny_pool_does_not_deadlock_concurrent_mutations(rls_database: tuple[str, str]) -> None:
    """The lock, the reads and the commit share one connection, so max_size=2 cannot be exhausted."""
    pool = await create_coordinator_pool(rls_database[1], min_size=1, max_size=2)
    try:
        service = MeshService(PostgresMeshStore(pool), lab_orchestrator)
        results = await asyncio.wait_for(
            asyncio.gather(*[service.scan(org, LAB_ASSET, NOW) for org in ("acme", "acme", "globex")]), timeout=30
        )
        assert sum(len(r) for r in results) == 6  # the second acme scan is a dedup no-op
    finally:
        await pool.close()


async def test_lock_is_released_when_the_action_fails(pools: tuple[asyncpg.Pool, asyncpg.Pool]) -> None:
    store = PostgresMeshStore(pools[0])
    with pytest.raises(RuntimeError):
        async with store.lock("acme"):
            raise RuntimeError("boom")
    async with asyncio.timeout(5), PostgresMeshStore(pools[1]).lock("acme"):  # would hang if still held
        pass


async def test_circuit_breaker_history_survives_a_restart_and_close_reopens_detection(
    pools: tuple[asyncpg.Pool, asyncpg.Pool],
) -> None:
    first = MeshService(PostgresMeshStore(pools[0]), lab_orchestrator)
    await first.scan("acme", LAB_ASSET, NOW)  # run 1: the automatic LAB-PUBLIC fix
    adapter = first._orchestrators["acme"]._adapter  # the lab fixture of this replica
    for _ in range(2):  # the misconfiguration keeps coming back: runs 2 and 3, each closed by a person
        adapter.tamper(LAB_ASSET, "public_access", True)  # type: ignore[attr-defined]
        open_ids = [i.incident_id for i in (await first.incidents("acme"))[0] if i.state is IncidentState.VERIFIED]
        for incident_id in open_ids:
            await first.close("acme", incident_id, "alice", NOW)
        await first.scan("acme", LAB_ASSET, NOW)
    restarted = MeshService(PostgresMeshStore(pools[1]), lab_orchestrator)  # new process, new lab fixture
    for incident_id in [i.incident_id for i in (await restarted.incidents("acme"))[0] if i.state is IncidentState.VERIFIED]:
        await restarted.close("acme", incident_id, "alice", NOW)
    (fourth,) = await restarted.scan("acme", LAB_ASSET, NOW)
    assert fourth.state is IncidentState.BLOCKED and fourth.history[-1][1] == "execution_blocked:circuit_breaker_open"


async def test_listing_pages_and_gets_by_id_across_replicas(pools: tuple[asyncpg.Pool, asyncpg.Pool]) -> None:
    a = MeshService(PostgresMeshStore(pools[0]), lab_orchestrator)
    b = MeshService(PostgresMeshStore(pools[1]), lab_orchestrator)
    await a.scan("acme", LAB_ASSET, NOW)
    page, total = await b.incidents("acme", limit=2, offset=0)
    rest, _ = await b.incidents("acme", limit=2, offset=2)
    assert total == 3 and len(page) == 2 and len(rest) == 1
    assert (await b.incident("acme", rest[0].incident_id)).incident_id == rest[0].incident_id


async def test_a_failed_action_still_persists_what_it_recorded(pools: tuple[asyncpg.Pool, asyncpg.Pool]) -> None:
    service = MeshService(PostgresMeshStore(pools[0]), lab_orchestrator)
    created = await service.scan("acme", LAB_ASSET, NOW)
    waiting = next(i for i in created if i.state is IncidentState.AWAITING_APPROVAL)

    def outage(orch: Any) -> None:
        orch.reject(waiting.incident_id, "user:alice", NOW)
        raise RuntimeError("connector down")

    with pytest.raises(RuntimeError):
        await service._mutate("acme", outage, NOW)
    replica = MeshService(PostgresMeshStore(pools[1]), lab_orchestrator)
    assert (await replica.incident("acme", waiting.incident_id)).state is IncidentState.CLOSED  # reject closes it
    assert (await replica.audit("acme", 1000))["intact"] is True
    await service.scan("acme", LAB_ASSET, NOW)  # the failing replica can still mutate: no forked audit head
