"""A database that is down must surface as a mapped store error (503), never a raw driver exception."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from datetime import UTC, datetime
from typing import Any
from uuid import uuid4

import asyncpg
import pytest

from art_sim.adapters.postgres_inventory import PostgresInventoryStore
from art_sim.adapters.postgres_mesh import PostgresMeshStore
from art_sim.adapters.postgres_store import PostgresOperationalStore
from art_sim.adapters.postgres_usage_ledger import PostgresUsageLedger
from art_sim.billing.models import Metric, UsageEvent
from art_sim.domain.exceptions import DependencyUnavailableError
from art_sim.mesh.store import MeshStoreError
from art_sim.platform.health import HealthService
from art_sim.platform.sqlite import OperationalStoreError

NOW = datetime(2026, 11, 10, tzinfo=UTC)
FAILURES = [
    ConnectionRefusedError("refused"),
    TimeoutError("acquire timed out"),
    asyncpg.InterfaceError("pool is closing"),
    asyncpg.PostgresError("server error"),
]


class _DownPool:
    """Stands in for an asyncpg pool whose server is unreachable."""

    def __init__(self, exc: BaseException) -> None:
        self._exc = exc

    def acquire(self, **_: Any) -> _DownPool:
        return self

    async def __aenter__(self) -> None:
        raise self._exc

    async def __aexit__(self, *_: object) -> None:  # pragma: no cover - never entered
        return None

    def __await__(self) -> Any:
        raise self._exc
        yield  # pragma: no cover


def _pool(exc: BaseException) -> Any:
    return _DownPool(exc)


@pytest.mark.parametrize("exc", FAILURES)
async def test_mesh_store_maps_driver_failures_to_mesh_store_error(exc: BaseException) -> None:
    store = PostgresMeshStore(_pool(exc))
    with pytest.raises(MeshStoreError):
        async with store.lock("acme"):
            pytest.fail("the lock must not be granted")  # pragma: no cover
    with pytest.raises(MeshStoreError):
        await store.load_open("acme", NOW)
    with pytest.raises(MeshStoreError):
        await store.commit("acme", [], [])


async def test_mesh_lock_wait_timeout_releases_the_connection() -> None:
    released: list[object] = []

    class Tx:
        async def start(self) -> None: ...

        async def rollback(self) -> None:
            released.append("rollback")

    class Conn:
        def transaction(self) -> Tx:
            return Tx()

        def is_in_transaction(self) -> bool:
            return False

        async def execute(self, *_: object) -> None:
            raise TimeoutError("command timed out")

    class Pool:
        async def acquire(self) -> Conn:
            return Conn()

        async def release(self, conn: object) -> None:
            released.append(conn)

    with pytest.raises(MeshStoreError, match="lock unavailable"):
        async with PostgresMeshStore(Pool()).lock("acme"):
            pytest.fail("the lock must not be granted")  # pragma: no cover
    assert len(released) == 1  # the connection went back to the pool


@pytest.mark.parametrize("exc", FAILURES)
async def test_usage_ledger_maps_driver_failures_to_503_type(exc: BaseException) -> None:
    ledger = PostgresUsageLedger(_pool(exc))
    event = UsageEvent("e1", "acme", Metric.SIMULATION_RUN, 1, NOW)
    calls: list[Callable[[], Awaitable[object]]] = [
        lambda: ledger.record(event),
        lambda: ledger.record_within(event, limit=5, start=NOW, end=NOW),
        lambda: ledger.contains("acme", "e1"),
        lambda: ledger.total("acme", Metric.SIMULATION_RUN, NOW, NOW),
    ]
    for call in calls:
        with pytest.raises(DependencyUnavailableError):
            await call()


@pytest.mark.parametrize("exc", FAILURES)
async def test_inventory_store_maps_driver_failures(exc: BaseException) -> None:
    store = PostgresInventoryStore(_pool(exc))
    bundle: Any = None  # never read: the pool fails before the bundle is used
    # The write endpoints already answer OperationalStoreError as INVENTORY_STORE_UNAVAILABLE (503).
    with pytest.raises(OperationalStoreError):
        await store.merge("acme", bundle)
    with pytest.raises(OperationalStoreError):
        await store.delete_asset("acme", uuid4())
    with pytest.raises(DependencyUnavailableError):
        await store.snapshot("acme")
    with pytest.raises(DependencyUnavailableError):
        await store.asset_count("acme")


@pytest.mark.parametrize("exc", FAILURES)
async def test_operational_store_maps_driver_failures_to_503_type(exc: BaseException) -> None:
    store = PostgresOperationalStore(_pool(exc))
    with pytest.raises(DependencyUnavailableError):
        await store.get_run(uuid4())
    with pytest.raises(DependencyUnavailableError):
        await store.initialize()
    with pytest.raises(DependencyUnavailableError):
        await store.health_check()
    with pytest.raises(DependencyUnavailableError):
        await store.list_events(uuid4())


@pytest.mark.parametrize("exc", [*FAILURES, RuntimeError("boom")])
async def test_readiness_reports_not_ready_for_any_probe_failure(exc: BaseException) -> None:
    async def probe() -> None:
        raise exc

    async def fine() -> None:
        return None

    status = await HealthService({"db": probe, "other": fine}).readiness()
    assert status.status == "not_ready"
    assert status.checks == {"db": "unavailable", "other": "ok"}
