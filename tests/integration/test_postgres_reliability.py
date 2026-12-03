"""Round 8 PostgreSQL reliability fixes: orphan recovery, approval expiry, late renew, idempotency tombstones, tenant index."""

from __future__ import annotations

import os
from collections.abc import AsyncGenerator
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID, uuid4

import asyncpg
import pytest

from art_sim.adapters.postgres_store import PostgresOperationalStore, create_coordinator_pool
from art_sim.platform.models import SimulationRun, SimulationRunStatus
from art_sim.platform.sqlite import OperationalStoreError
from art_sim.remediation.models import ApprovalStatus
from art_sim.worker.dispatcher import BrokerSimulationDispatcher
from art_sim.worker.serve import reconcile_stuck_runs

DSN = os.getenv("ART_PG_TEST_DSN", "postgresql://postgres:devpw@127.0.0.1:55432/artsim")
APPROVAL_TTL = timedelta(hours=1)


class _Clock:
    def __init__(self) -> None:
        self.now = datetime.now(UTC)

    def __call__(self) -> datetime:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += timedelta(seconds=seconds)


class _Transport:
    """Broker double that records published jobs and honours the dedup key like the real transport."""

    def __init__(self) -> None:
        self.jobs: list[Any] = []
        self._keys: set[str] = set()

    async def publish(self, job: Any, deduplication_key: str) -> bool:
        if deduplication_key in self._keys:
            return False
        self._keys.add(deduplication_key)
        self.jobs.append(job)
        return True


@pytest.fixture
async def env() -> AsyncGenerator[tuple[PostgresOperationalStore, _Clock]]:
    try:
        probe = await asyncpg.connect(DSN, timeout=3)
    except (OSError, asyncpg.PostgresError):
        pytest.skip("No PostgreSQL reachable for integration tests")
    await probe.close()
    pool = await create_coordinator_pool(DSN, min_size=1, max_size=8)
    clock = _Clock()
    store = PostgresOperationalStore(pool, clock=clock, approval_ttl=APPROVAL_TTL)
    await store.initialize()
    async with pool.acquire() as conn:
        await conn.execute(
            "TRUNCATE simulation_reviews, simulation_results, audit_events, api_idempotency, "
            "workflow_checkpoints, worker_leases, simulation_runs RESTART IDENTITY CASCADE"
        )
    yield store, clock
    await store.close()


def _run(**update: Any) -> SimulationRun:
    return SimulationRun(
        scenario_id="shadow-demo", graph_version="g-v1", workflow_version="v1", created_by="pg-test", **update
    )


async def _waiting(store: PostgresOperationalStore, run: SimulationRun | None = None) -> SimulationRun:
    run = run or _run()
    await store.create_run(run)
    claim = await store.acquire_execution(run.run_id, "w", uuid4(), lease_seconds=60)
    assert claim is not None
    return await store.mark_waiting_approval(run.run_id, "w", claim.fencing_token)


# ---- 1. orphaned RUNNING runs ------------------------------------------------------------------


async def test_reconciler_recovers_running_run_whose_lease_expired_but_not_a_live_one(
    env: tuple[PostgresOperationalStore, _Clock],
) -> None:
    store, clock = env
    orphan, live = _run(), _run()
    for run in (orphan, live):
        await store.create_run(run)
    assert await store.acquire_execution(orphan.run_id, "dead-worker", uuid4(), lease_seconds=10)
    assert await store.acquire_execution(live.run_id, "live-worker", uuid4(), lease_seconds=3600)
    transport = _Transport()
    dispatcher = BrokerSimulationDispatcher(store, transport)  # type: ignore[arg-type]
    threshold = timedelta(seconds=300)

    clock.advance(200)  # expired, but not yet by a whole visibility timeout: the broker may still redeliver
    assert await reconcile_stuck_runs(store, dispatcher, older_than=threshold, now=clock.now) == 0

    clock.advance(200)  # lease expired > 300 s ago
    assert await reconcile_stuck_runs(store, dispatcher, older_than=threshold, now=clock.now) == 1
    assert [job.run_id for job in transport.jobs] == [orphan.run_id]
    assert transport.jobs[0].attempt == 2  # the next execution attempt, as for any recovered lease

    # Another pass publishes nothing new: the stable message id is deduplicated.
    await reconcile_stuck_runs(store, dispatcher, older_than=threshold, now=clock.now)
    assert len(transport.jobs) == 1

    # And the recovered job can really be claimed by a new worker.
    assert await store.acquire_execution(orphan.run_id, "w2", uuid4(), expected_attempt=2) is not None


# ---- 2. approval expiry ------------------------------------------------------------------------


async def test_expired_waiting_approval_is_closed_by_the_reconciler_and_later_purged(
    env: tuple[PostgresOperationalStore, _Clock],
) -> None:
    store, clock = env
    stale = await _waiting(store)
    clock.advance(1800)
    fresh = await _waiting(store)
    clock.advance(1900)  # stale waited 3700 s > 1 h; fresh 1900 s
    transport = _Transport()

    await reconcile_stuck_runs(
        store, BrokerSimulationDispatcher(store, transport), older_than=timedelta(seconds=300), now=clock.now  # type: ignore[arg-type]
    )

    closed = await store.get_run(stale.run_id)
    assert closed.status is SimulationRunStatus.REJECTED and closed.error_code == "APPROVAL_EXPIRED"
    assert closed.approval_status is ApprovalStatus.REJECTED
    assert "simulation.approval_expired" in [e.event_type for e in await store.list_events(stale.run_id)]
    assert (await store.get_run(fresh.run_id)).status is SimulationRunStatus.WAITING_APPROVAL
    assert transport.jobs == []  # nothing to execute for either

    assert await store.expire_pending_approvals() == 0  # idempotent
    clock.advance(10)
    assert await store.purge_expired_runs(older_than=clock.now, dry_run=False) == 1  # the closed run is purgeable
    with pytest.raises(OperationalStoreError):
        await store.get_run(stale.run_id)
    assert (await store.get_run(fresh.run_id)).status is SimulationRunStatus.WAITING_APPROVAL


async def test_expiry_is_bounded_per_pass_and_off_without_a_ttl(env: tuple[PostgresOperationalStore, _Clock]) -> None:
    store, clock = env
    for _ in range(3):
        await _waiting(store)
    clock.advance(4000)
    assert await store.expire_pending_approvals(limit=2) == 2
    assert await store.expire_pending_approvals(limit=2) == 1
    unbounded = PostgresOperationalStore(store._pool, clock=clock)
    assert await unbounded.expire_pending_approvals() == 0


# ---- 4. late heartbeat -------------------------------------------------------------------------


async def test_a_renew_racing_the_release_cannot_revive_the_lease(env: tuple[PostgresOperationalStore, _Clock]) -> None:
    store, clock = env
    run = _run()
    await store.create_run(run)
    claim = await store.acquire_execution(run.run_id, "w", uuid4(), lease_seconds=60)
    assert claim is not None
    await store.mark_waiting_approval(run.run_id, "w", claim.fencing_token)  # lease ends at clock.now

    clock.advance(-1)  # the heartbeat read its clock just before the release committed
    assert await store.renew_execution(run.run_id, "w", claim.fencing_token, lease_seconds=200) is False
    clock.advance(1)

    from art_sim.remediation.models import ApprovalDecision

    await store.decide(run.run_id, ApprovalDecision.APPROVED, "approver", "Reviewed the evidence.")
    resumed = await store.acquire_execution(run.run_id, "w2", uuid4(), lease_seconds=60)
    assert resumed is not None  # the approved resume is claimable, not NOT_CLAIMED
    assert resumed.fencing_token > claim.fencing_token


# ---- 6. idempotency replay after retention -----------------------------------------------------


async def test_replaying_a_purged_idempotency_key_conflicts_instead_of_creating_a_free_run(
    env: tuple[PostgresOperationalStore, _Clock],
) -> None:
    store, clock = env
    run = _run()
    created, was_created = await store.create_run_idempotent(run, "tombstone-key-01")
    assert was_created
    claim = await store.acquire_execution(created.run_id, "w", uuid4())
    assert claim is not None
    await store.fail_execution(created.run_id, "w", claim.fencing_token, "SIMULATION_FAILED")
    clock.advance(10)
    assert await store.purge_expired_runs(older_than=clock.now, dry_run=False) == 1

    with pytest.raises(OperationalStoreError, match="purged"):
        await store.create_run_idempotent(_run(), "tombstone-key-01")
    async with store._pool.acquire() as conn:
        assert await conn.fetchval("SELECT count(*) FROM simulation_runs") == 0
        assert await conn.fetchval("SELECT count(*) FROM api_idempotency") == 1  # the tombstone


# ---- 7. tenant filter uses the generated column -------------------------------------------------


async def test_list_runs_filters_on_the_organization_column_and_can_use_its_index(
    env: tuple[PostgresOperationalStore, _Clock],
) -> None:
    store, _ = env
    acme, globex, legacy = _run(organization_id="acme"), _run(organization_id="globex"), _run()
    for run in (acme, globex, legacy):
        await store.create_run(run)
    async with store._pool.acquire() as conn:  # a row written before tenancy existed has no organization key
        await conn.execute(
            "UPDATE simulation_runs SET payload=(payload::jsonb - 'organization_id')::text WHERE run_id=$1", legacy.run_id
        )

    def ids(runs: tuple[SimulationRun, ...]) -> set[UUID]:
        return {run.run_id for run in runs}

    assert ids(await store.list_runs(organization_id="acme")) == {acme.run_id}
    assert ids(await store.list_runs(organization_id="globex")) == {globex.run_id}
    assert ids(await store.list_runs(organization_id="default")) == {legacy.run_id}  # COALESCE semantics kept
    assert ids(await store.list_runs()) == {acme.run_id, globex.run_id, legacy.run_id}

    async with store._pool.acquire() as conn, conn.transaction():
        await conn.execute("SET LOCAL enable_seqscan = off")
        plan = "\n".join(
            row[0]
            for row in await conn.fetch(
                "EXPLAIN SELECT payload FROM simulation_runs WHERE organization_id=$1 "
                "ORDER BY updated_at DESC, run_id DESC LIMIT 50",
                "acme",
            )
        )
    assert "ix_simulation_runs_organization_updated_at" in plan
