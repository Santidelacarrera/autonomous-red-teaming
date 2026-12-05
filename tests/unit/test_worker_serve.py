"""Lease recovery on redelivery, outage handling in the worker, and the production consume loop."""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, cast
from uuid import uuid4

import pytest

from art_sim.api.services import ScenarioCatalog
from art_sim.domain.exceptions import DependencyUnavailableError
from art_sim.platform.checkpoint import sqlite_langgraph_checkpointer
from art_sim.platform.models import SimulationRun, SimulationRunStatus
from art_sim.platform.sqlite import SqliteOperationalStore
from art_sim.worker.fixtures import shadow_demo_scenario
from art_sim.worker.jobs import SimulationJobV1
from art_sim.worker.retry import TransientAdapterError
from art_sim.worker.serve import LoopSettings, consume_loop
from art_sim.worker.shadow import InMemoryScenarioRepository
from art_sim.worker.worker import SimulationWorker, WorkerRunResult, WorkerSettings
from art_sim.worker.workflow import DurableSimulationWorkflow


def _run() -> SimulationRun:
    return SimulationRun(
        scenario_id="shadow-demo",
        graph_version="unresolved",
        workflow_version="worker-v1",
        created_by="serve-test",
        request_id="serve-correlation",
    )


async def test_redelivered_job_reclaims_an_expired_lease_with_higher_fencing(tmp_path: Path) -> None:
    now = [datetime(2026, 1, 1, tzinfo=UTC)]
    store = SqliteOperationalStore(tmp_path / "lease.sqlite3", clock=lambda: now[0])
    await store.initialize()
    run = _run()
    await store.create_run(run)
    first = await store.acquire_execution(run.run_id, "dead", uuid4(), lease_seconds=10, expected_attempt=1)
    assert first is not None and first.attempt == 1
    # A duplicate delivery of the same job while the lease is live is still refused.
    assert await store.acquire_execution(run.run_id, "other", uuid4(), expected_attempt=1) is None
    now[0] += timedelta(seconds=11)
    # A job from the future (ahead of the durable counter) is never claimed.
    assert await store.acquire_execution(run.run_id, "other", uuid4(), expected_attempt=9) is None
    # Redis redelivers the attempt-1 job after the owner died: it recovers as attempt 2.
    second = await store.acquire_execution(run.run_id, "other", uuid4(), expected_attempt=1)
    assert second is not None and second.attempt == 2
    assert second.fencing_token > first.fencing_token


async def test_dispatch_attempt_reuses_live_lease_and_advances_after_expiry(tmp_path: Path) -> None:
    now = [datetime(2026, 1, 1, tzinfo=UTC)]
    store = SqliteOperationalStore(tmp_path / "generation.sqlite3", clock=lambda: now[0])
    await store.initialize()
    run = _run()
    await store.create_run(run)
    assert await store.next_execution_attempt(run.run_id) == 1
    first = await store.acquire_execution(run.run_id, "worker", uuid4(), lease_seconds=10)
    assert first is not None
    assert await store.next_execution_attempt(run.run_id) == 1
    now[0] += timedelta(seconds=10)
    assert await store.next_execution_attempt(run.run_id) == 2
    second = await store.acquire_execution(run.run_id, "worker", uuid4(), lease_seconds=10)
    assert second is not None
    assert await store.next_execution_attempt(run.run_id) == 2
    await store.release_execution(run.run_id, "worker", second.fencing_token)
    assert await store.next_execution_attempt(run.run_id) == 3


def test_job_deduplication_keeps_human_decision_phases_distinct() -> None:
    from art_sim.remediation.models import ApprovalStatus

    pending = _run()
    identities = {
        SimulationJobV1.for_run(pending.model_copy(update={"approval_status": state}), 2).message_id
        for state in (ApprovalStatus.PENDING, ApprovalStatus.APPROVED, ApprovalStatus.REJECTED)
    }
    assert len(identities) == 3
    assert SimulationJobV1.for_run(pending, 2).message_id == SimulationJobV1.for_run(pending, 2).message_id


class _OutageOnceStore(SqliteOperationalStore):
    outages = 1

    async def complete_execution(self, *args: Any, **kwargs: Any) -> Any:
        if self.outages:
            self.outages -= 1
            raise DependencyUnavailableError("Operational store is unavailable")
        return await super().complete_execution(*args, **kwargs)


async def test_store_outage_while_completing_leaves_run_running_then_recovers(tmp_path: Path) -> None:
    database = tmp_path / "outage.sqlite3"
    now = [datetime(2026, 1, 1, tzinfo=UTC)]
    store = _OutageOnceStore(database, clock=lambda: now[0])
    await store.initialize()
    scenario = shadow_demo_scenario(requires_approval=False)
    run = _run()
    await store.create_run(run)
    async with sqlite_langgraph_checkpointer(database) as saver:
        worker = SimulationWorker(
            store,
            ScenarioCatalog((scenario.scenario_id,)),
            InMemoryScenarioRepository((scenario,)),
            DurableSimulationWorkflow(saver, b"o" * 32),
            owner_id="outage-worker",
            settings=WorkerSettings(lease_seconds=5),
        )
        with pytest.raises(DependencyUnavailableError):
            await worker.run(run.run_id)
        assert (await store.get_run(run.run_id)).status is SimulationRunStatus.RUNNING
        now[0] += timedelta(seconds=6)  # lease expires; the broker redelivers the attempt-1 job
        assert await worker.run(run.run_id) is WorkerRunResult.SUCCEEDED


class _GetRunOutageStore(SqliteOperationalStore):
    async def get_run(self, run_id: Any) -> Any:
        raise DependencyUnavailableError("Operational store is unavailable")


async def test_store_outage_reading_the_run_is_raised_for_retry_not_acked_as_invalid(tmp_path: Path) -> None:
    store = _GetRunOutageStore(tmp_path / "getrun.sqlite3")
    await store.initialize()
    scenario = shadow_demo_scenario(requires_approval=False)
    run = _run()
    await store.create_run(run)
    async with sqlite_langgraph_checkpointer(tmp_path / "getrun.sqlite3") as saver:
        worker = SimulationWorker(
            store,
            ScenarioCatalog((scenario.scenario_id,)),
            InMemoryScenarioRepository((scenario,)),
            DurableSimulationWorkflow(saver, b"o" * 32),
            owner_id="outage-worker",
        )
        with pytest.raises(DependencyUnavailableError):
            await worker.run_job(SimulationJobV1.for_run(run, 1))


# ---- consume loop ---------------------------------------------------------------------------


async def test_idle_consumer_yields_to_shutdown_instead_of_spinning() -> None:
    stop = asyncio.Event()

    class ImmediateIdleConsumer:
        polls = 0

        async def receive(self, *, timeout_seconds: float = 5.0) -> None:
            self.polls += 1
            # Bound even the broken implementation, so a regression fails without hanging.
            if self.polls == 100:
                stop.set()

    consumer = ImmediateIdleConsumer()

    async def request_shutdown() -> None:
        await asyncio.sleep(0)
        stop.set()

    shutdown = asyncio.create_task(request_shutdown())
    await consume_loop(cast(Any, consumer), _Worker(WorkerRunResult.SUCCEEDED), stop, _settings())
    await shutdown
    assert consumer.polls < 100


@pytest.mark.parametrize(("state", "category"), [
    ("42501", "permission"), ("23503", "integrity"), ("23505", "integrity"),
    ("23514", "integrity"), ("42P01", "schema"), ("42703", "schema"),
    ("08006", "connectivity"), ("08003", "connectivity"), ("57P01", "connectivity"),
    ("secret-unknown-state", "unavailable"),
])
async def test_job_failure_records_only_fixed_database_category(
    state: str, category: str, caplog: pytest.LogCaptureFixture,
) -> None:
    class DatabaseFault(Exception):
        sqlstate = state

    error = DependencyUnavailableError("secret-adapter-message")
    error.__cause__ = DatabaseFault("secret-table-name secret-dsn secret-token")
    stop, delivery = asyncio.Event(), _Delivery()
    await consume_loop(
        cast(Any, _Consumer(stop, delivery)), _Worker(error), stop, _settings(),
    )
    assert f"dependency_category={category}" in caplog.text
    assert "secret-" not in caplog.text
    assert delivery.settled == ["retry"]


class _Delivery:
    def __init__(self, attempt: int = 1) -> None:
        self.payload = b"{}"
        self.delivery_id = "1-0"
        self.correlation_id = "c"
        self.delivery_attempt = attempt
        self.settled: list[str] = []
        self.extensions = 0

    async def acknowledge(self) -> None:
        self.settled.append("ack")

    async def retry_later(self) -> None:
        self.settled.append("retry")

    async def negative_acknowledge(self, *, requeue: bool) -> None:
        del requeue

    async def extend_visibility(self, timeout_seconds: int) -> None:
        del timeout_seconds
        self.extensions += 1

    async def dead_letter(self, reason_code: str) -> None:
        self.settled.append(f"dlq:{reason_code}")


class _Consumer:
    def __init__(self, stop: asyncio.Event, *items: _Delivery | Exception) -> None:
        self._stop = stop
        self._items = list(items)

    async def receive(self, *, timeout_seconds: float = 5.0) -> Any:
        del timeout_seconds
        if not self._items:
            self._stop.set()
            return None
        item = self._items.pop(0)
        if isinstance(item, Exception):
            raise item
        return item


class _Worker:
    def __init__(self, outcome: WorkerRunResult | Exception, delay: float = 0.0) -> None:
        self.outcome = outcome
        self.delay = delay
        self.started = asyncio.Event()

    async def run_serialized(self, payload: bytes | str) -> WorkerRunResult:
        del payload
        self.started.set()
        await asyncio.sleep(self.delay)
        if isinstance(self.outcome, Exception):
            raise self.outcome
        return self.outcome

    async def fail_after_delivery_exhausted(self, payload: bytes | str) -> bool:
        del payload
        return False


def _settings(**overrides: Any) -> LoopSettings:
    values: dict[str, Any] = {
        "max_delivery_attempts": 3,
        "extend_visibility_every_seconds": 0.01,
        "visibility_timeout_seconds": 30,
        "shutdown_grace_seconds": 0.2,
        "receive_timeout_seconds": 0.01,
    }
    values.update(overrides)
    return LoopSettings(**values)


@pytest.mark.parametrize(
    "result",
    [WorkerRunResult.SUCCEEDED, WorkerRunResult.WAITING_APPROVAL, WorkerRunResult.NOT_CLAIMED, WorkerRunResult.INVALID_JOB],
)
async def test_terminal_results_are_acknowledged(result: WorkerRunResult) -> None:
    stop, delivery = asyncio.Event(), _Delivery()
    await consume_loop(cast(Any, _Consumer(stop, delivery)), _Worker(result), stop, _settings())
    assert delivery.settled == ["ack"]


@pytest.mark.parametrize("error", [DependencyUnavailableError("db"), TransientAdapterError("x"), RuntimeError("bug")])
async def test_failures_retry_later_then_dead_letter_at_max_attempts(error: Exception) -> None:
    stop, first, last = asyncio.Event(), _Delivery(attempt=1), _Delivery(attempt=3)
    await consume_loop(cast(Any, _Consumer(stop, first, last)), _Worker(error), stop, _settings())
    assert first.settled == ["retry"]
    assert last.settled == ["dlq:MAX_DELIVERY_ATTEMPTS"]


async def test_receive_error_does_not_kill_the_loop_and_visibility_is_extended() -> None:
    stop, delivery = asyncio.Event(), _Delivery()
    consumer = _Consumer(stop, ConnectionError("redis down"), delivery)
    worker = _Worker(WorkerRunResult.SUCCEEDED, delay=0.1)
    await consume_loop(cast(Any, consumer), worker, stop, _settings())
    assert delivery.settled == ["ack"]
    assert delivery.extensions >= 1


async def test_shutdown_lets_the_in_flight_job_finish_within_grace() -> None:
    stop, delivery = asyncio.Event(), _Delivery()
    worker = _Worker(WorkerRunResult.SUCCEEDED, delay=0.1)
    loop_task = asyncio.create_task(consume_loop(cast(Any, _Consumer(stop, delivery)), worker, stop, _settings()))
    await worker.started.wait()
    stop.set()
    await loop_task
    assert delivery.settled == ["ack"]


async def test_shutdown_grace_expiry_leaves_the_message_for_redelivery() -> None:
    stop, delivery = asyncio.Event(), _Delivery()
    worker = _Worker(WorkerRunResult.SUCCEEDED, delay=30)
    loop_task = asyncio.create_task(
        consume_loop(cast(Any, _Consumer(stop, delivery)), worker, stop, _settings(shutdown_grace_seconds=0.05))
    )
    await worker.started.wait()
    stop.set()
    await asyncio.wait_for(loop_task, 5)
    assert delivery.settled == []


# ------------------------------------------------------------------ stuck-run reconciliation


class _Transport:
    """Fails the first publish of a run (outage after commit), dedups by key like the Redis transport."""

    def __init__(self, fail_first: bool = False) -> None:
        self.fail_first = fail_first
        self.jobs: list[Any] = []
        self._keys: set[str] = set()

    async def publish(self, job: Any, deduplication_key: str) -> bool:
        if self.fail_first:
            self.fail_first = False
            raise TransientAdapterError("redis down")
        if deduplication_key in self._keys:
            return False
        self._keys.add(deduplication_key)
        self.jobs.append(job)
        return True


async def test_reconcile_redispatches_old_created_and_resuming_runs_only(tmp_path: Path) -> None:
    from art_sim.remediation.models import ApprovalDecision
    from art_sim.worker.dispatcher import BrokerSimulationDispatcher
    from art_sim.worker.retry import RetryPolicy
    from art_sim.worker.serve import reconcile_stuck_runs

    now = [datetime.now(UTC)]  # runs carry real-time updated_at, so the fake clock starts there
    store = SqliteOperationalStore(tmp_path / "reconcile.sqlite3", clock=lambda: now[0])
    await store.initialize()
    stuck, fresh, leased = _run(), _run(), _run()
    waiting = _run().model_copy(update={"status": SimulationRunStatus.WAITING_APPROVAL})
    for run in (stuck, waiting, leased):
        await store.create_run(run)
    assert await store.acquire_execution(leased.run_id, "live-owner", uuid4(), lease_seconds=3600) is not None
    await store.decide(waiting.run_id, ApprovalDecision.APPROVED, "approver", "Reviewed evidence.")  # -> RESUMING
    now[0] += timedelta(seconds=400)
    await store.create_run(fresh.model_copy(update={"updated_at": now[0]}))  # created just now

    transport = _Transport(fail_first=True)
    dispatcher = BrokerSimulationDispatcher(store, transport, retry_policy=RetryPolicy(max_attempts=1))  # type: ignore[arg-type]
    threshold = timedelta(seconds=300)

    # First pass: the failed publish of the first run is logged and skipped, the rest go out.
    await reconcile_stuck_runs(store, dispatcher, older_than=threshold, now=now[0])
    await reconcile_stuck_runs(store, dispatcher, older_than=threshold, now=now[0])  # second pass finishes the job
    published = {job.run_id for job in transport.jobs}
    assert published == {stuck.run_id, waiting.run_id}
    assert fresh.run_id not in published and leased.run_id not in published  # fresh and leased are left alone

    # A third pass is a no-op: the stable message id is deduplicated, never double-published.
    await reconcile_stuck_runs(store, dispatcher, older_than=threshold, now=now[0])
    assert len(transport.jobs) == 2


async def test_reconcile_batch_is_bounded(tmp_path: Path) -> None:
    from art_sim.worker.dispatcher import BrokerSimulationDispatcher
    from art_sim.worker.serve import reconcile_stuck_runs

    now = [datetime.now(UTC)]  # runs carry real-time updated_at, so the fake clock starts there
    store = SqliteOperationalStore(tmp_path / "batch.sqlite3", clock=lambda: now[0])
    await store.initialize()
    for _ in range(5):
        await store.create_run(_run())
    now[0] += timedelta(hours=1)
    transport = _Transport()
    count = await reconcile_stuck_runs(
        store, BrokerSimulationDispatcher(store, transport), older_than=timedelta(seconds=300), now=now[0], batch=2  # type: ignore[arg-type]
    )
    assert count == 2 and len(transport.jobs) == 2
