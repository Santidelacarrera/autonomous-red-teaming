"""Round 6: approval recovery across pods, delivery exhaustion, lease loss, phase budgets, checkpoint cleanup."""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, cast
from uuid import UUID, uuid4

import pytest
from pydantic import ValidationError

from art_sim.api.services import ScenarioCatalog
from art_sim.domain.exceptions import DependencyUnavailableError
from art_sim.platform.checkpoint import sqlite_langgraph_checkpointer
from art_sim.platform.models import SimulationRun, SimulationRunStatus
from art_sim.platform.sqlite import LeaseLostError, SqliteOperationalStore
from art_sim.remediation.models import ApprovalDecision
from art_sim.worker.broker import BrokerProvider, BrokerSettings
from art_sim.worker.fixtures import shadow_demo_scenario
from art_sim.worker.jobs import SimulationJobV1
from art_sim.worker.models import SimulationScenario
from art_sim.worker.serve import LoopSettings, _streams_settings, consume_loop
from art_sim.worker.shadow import InMemoryScenarioRepository
from art_sim.worker.worker import SimulationWorker, WorkerRunResult, WorkerSettings
from art_sim.worker.workflow import DurableSimulationWorkflow

SECRET = b"r" * 32


def _run(scenario: SimulationScenario) -> SimulationRun:
    return SimulationRun(
        scenario_id=scenario.scenario_id,
        graph_version="unresolved",
        workflow_version="worker-v1",
        created_by="operator",
        request_id="request-round6",
    )


def _worker(
    store: SqliteOperationalStore,
    scenario: SimulationScenario,
    workflow: DurableSimulationWorkflow,
    owner: str,
    **settings: Any,
) -> SimulationWorker:
    return SimulationWorker(
        store,
        ScenarioCatalog((scenario.scenario_id,)),
        InMemoryScenarioRepository((scenario,)),
        workflow,
        owner_id=owner,
        settings=WorkerSettings(**settings) if settings else None,
    )


async def _has_checkpoint(saver: Any, run_id: UUID, suffix: str) -> bool:
    config = {"configurable": {"thread_id": f"{run_id}:{suffix}"}}
    return (await saver.aget_tuple(config)) is not None


# ---- 1. approval checkpoint lost with the pod -------------------------------------------------


@pytest.mark.parametrize(
    ("decision", "expected", "status"),
    [
        (ApprovalDecision.APPROVED, WorkerRunResult.SUCCEEDED, SimulationRunStatus.SUCCEEDED),
        (ApprovalDecision.REJECTED, WorkerRunResult.REJECTED, SimulationRunStatus.REJECTED),
    ],
)
async def test_recorded_decision_resumes_on_a_pod_without_the_checkpoint(
    tmp_path: Path,
    decision: ApprovalDecision,
    expected: WorkerRunResult,
    status: SimulationRunStatus,
) -> None:
    store = SqliteOperationalStore(tmp_path / "store.sqlite3")
    await store.initialize()
    scenario = shadow_demo_scenario()
    run = _run(scenario)
    await store.create_run(run)
    async with sqlite_langgraph_checkpointer(tmp_path / "pod-a.sqlite3") as saver_a:
        first = _worker(store, scenario, DurableSimulationWorkflow(saver_a, SECRET), "pod-a")
        assert await first.run(run.run_id) is WorkerRunResult.WAITING_APPROVAL
    await store.decide(run.run_id, decision, "approver")

    # A different pod: its checkpoint file has never seen this run.
    async with sqlite_langgraph_checkpointer(tmp_path / "pod-b.sqlite3") as saver_b:
        second = _worker(store, scenario, DurableSimulationWorkflow(saver_b, SECRET), "pod-b")
        assert await second.run(run.run_id) is expected
    assert (await store.get_run(run.run_id)).status is status


# ---- 2. delivery exhaustion fails the run instead of stranding it -----------------------------


class _OutageOnComplete(SqliteOperationalStore):
    async def complete_execution(self, *args: Any, **kwargs: Any) -> Any:
        raise DependencyUnavailableError("Operational store is unavailable")


async def test_exhausted_delivery_fails_the_run_with_its_own_fence(tmp_path: Path) -> None:
    store = _OutageOnComplete(tmp_path / "exhaust.sqlite3")
    await store.initialize()
    scenario = shadow_demo_scenario(requires_approval=False)
    run = _run(scenario)
    await store.create_run(run)
    async with sqlite_langgraph_checkpointer(tmp_path / "cp.sqlite3") as saver:
        worker = _worker(store, scenario, DurableSimulationWorkflow(saver, SECRET), "w1")
        job = SimulationJobV1.for_run(run, 1)
        with pytest.raises(DependencyUnavailableError):
            await worker.run_job(job)
        assert (await store.get_run(run.run_id)).status is SimulationRunStatus.RUNNING
        assert await worker.fail_after_delivery_exhausted(job.encode()) is True
    final = await store.get_run(run.run_id)
    assert final.status is SimulationRunStatus.FAILED
    assert final.error_code == "MAX_DELIVERY_ATTEMPTS"


async def test_exhausted_delivery_never_takes_a_live_foreign_lease(tmp_path: Path) -> None:
    store = SqliteOperationalStore(tmp_path / "live.sqlite3")
    await store.initialize()
    scenario = shadow_demo_scenario(requires_approval=False)
    run = _run(scenario)
    await store.create_run(run)
    assert await store.acquire_execution(run.run_id, "other", uuid4(), lease_seconds=300) is not None
    async with sqlite_langgraph_checkpointer(tmp_path / "cp.sqlite3") as saver:
        worker = _worker(store, scenario, DurableSimulationWorkflow(saver, SECRET), "w2")
        job = SimulationJobV1.for_run(run, 1)
        assert await worker.fail_after_delivery_exhausted(job.encode()) is False
    assert (await store.get_run(run.run_id)).status is SimulationRunStatus.RUNNING


class _Delivery:
    def __init__(self, attempt: int) -> None:
        self.payload = b"{}"
        self.delivery_id = "1-0"
        self.correlation_id = "c"
        self.delivery_attempt = attempt
        self.settled: list[str] = []

    async def acknowledge(self) -> None:
        self.settled.append("ack")

    async def retry_later(self) -> None:
        self.settled.append("retry")

    async def negative_acknowledge(self, *, requeue: bool) -> None:
        del requeue

    async def extend_visibility(self, timeout_seconds: int) -> None:
        del timeout_seconds

    async def dead_letter(self, reason_code: str) -> None:
        self.settled.append(f"dlq:{reason_code}")


class _Consumer:
    def __init__(self, stop: asyncio.Event, *items: _Delivery) -> None:
        self._stop = stop
        self._items = list(items)

    async def receive(self, *, timeout_seconds: float = 5.0) -> Any:
        del timeout_seconds
        if not self._items:
            self._stop.set()
            return None
        return self._items.pop(0)


class _Runner:
    def __init__(self, outcome: WorkerRunResult | Exception) -> None:
        self.outcome = outcome
        self.failed_payloads: list[bytes | str] = []

    async def run_serialized(self, payload: bytes | str) -> WorkerRunResult:
        del payload
        if isinstance(self.outcome, Exception):
            raise self.outcome
        return self.outcome

    async def fail_after_delivery_exhausted(self, payload: bytes | str) -> bool:
        self.failed_payloads.append(payload)
        return True


def _loop_settings() -> LoopSettings:
    return LoopSettings(
        max_delivery_attempts=3,
        extend_visibility_every_seconds=10.0,
        visibility_timeout_seconds=30,
        shutdown_grace_seconds=0.2,
        receive_timeout_seconds=0.01,
    )


async def test_last_failed_delivery_fails_the_run_then_dead_letters() -> None:
    stop, early, last = asyncio.Event(), _Delivery(1), _Delivery(3)
    runner = _Runner(DependencyUnavailableError("db"))
    await consume_loop(cast(Any, _Consumer(stop, early, last)), runner, stop, _loop_settings())
    assert early.settled == ["retry"]
    assert last.settled == ["dlq:MAX_DELIVERY_ATTEMPTS"]
    assert runner.failed_payloads == [b"{}"]


class _BrokenRunner(_Runner):
    async def fail_after_delivery_exhausted(self, payload: bytes | str) -> bool:
        raise DependencyUnavailableError("still down")


async def test_dead_letter_proceeds_when_the_terminal_write_also_fails() -> None:
    stop, last = asyncio.Event(), _Delivery(3)
    await consume_loop(
        cast(Any, _Consumer(stop, last)), _BrokenRunner(RuntimeError("bug")), stop, _loop_settings()
    )
    assert last.settled == ["dlq:MAX_DELIVERY_ATTEMPTS"]


# ---- 3. lease lost after a successful claim is not NOT_CLAIMED --------------------------------


class _LeaseLostOnComplete(SqliteOperationalStore):
    async def complete_execution(self, *args: Any, **kwargs: Any) -> Any:
        raise LeaseLostError("Worker does not own this simulation run")

    async def fail_execution(self, *args: Any, **kwargs: Any) -> Any:
        raise LeaseLostError("Worker does not own this simulation run")


async def test_lease_lost_after_claim_is_distinct_from_not_claimed(tmp_path: Path) -> None:
    store = _LeaseLostOnComplete(tmp_path / "lost.sqlite3")
    await store.initialize()
    scenario = shadow_demo_scenario(requires_approval=False)
    run = _run(scenario)
    await store.create_run(run)
    async with sqlite_langgraph_checkpointer(tmp_path / "cp.sqlite3") as saver:
        worker = _worker(store, scenario, DurableSimulationWorkflow(saver, SECRET), "loser")
        assert await worker.run(run.run_id) is WorkerRunResult.LEASE_LOST
        # A second delivery while that lease is still live never claims: genuinely NOT_CLAIMED.
        job = SimulationJobV1.for_run(run, 1)
        assert await worker.run_job(job) is WorkerRunResult.NOT_CLAIMED


async def test_lease_lost_is_retried_never_acknowledged() -> None:
    stop, first, last = asyncio.Event(), _Delivery(1), _Delivery(3)
    runner = _Runner(WorkerRunResult.LEASE_LOST)
    await consume_loop(cast(Any, _Consumer(stop, first, last)), runner, stop, _loop_settings())
    assert first.settled == ["retry"]
    assert last.settled == ["dlq:MAX_DELIVERY_ATTEMPTS"]
    assert runner.failed_payloads == [b"{}"]


# ---- 4. per-phase recovery budget ------------------------------------------------------------


async def test_pre_approval_recoveries_do_not_starve_the_approved_resume(tmp_path: Path) -> None:
    now = [datetime(2026, 1, 1, tzinfo=UTC)]
    store = SqliteOperationalStore(tmp_path / "phase.sqlite3", clock=lambda: now[0])
    await store.initialize()
    scenario = shadow_demo_scenario()
    run = _run(scenario)
    await store.create_run(run)
    # Two owners die before the third pre-approval attempt.
    for expected in (1, 2):
        claim = await store.acquire_execution(
            run.run_id, f"dead-{expected}", uuid4(), lease_seconds=5, expected_attempt=expected
        )
        assert claim is not None and claim.attempt == expected
        now[0] += timedelta(seconds=6)
    async with sqlite_langgraph_checkpointer(tmp_path / "cp.sqlite3") as saver:
        worker = _worker(store, scenario, DurableSimulationWorkflow(saver, SECRET), "live")
        assert await worker.run(run.run_id) is WorkerRunResult.WAITING_APPROVAL
        waiting = await store.get_run(run.run_id)
        assert waiting.attempt_base == 3
        await store.decide(run.run_id, ApprovalDecision.APPROVED, "approver")
        # attempt 4 overall, but only attempt 1 of the post-approval phase.
        assert await store.next_execution_attempt(run.run_id) == 4
        assert await worker.run(run.run_id) is WorkerRunResult.SUCCEEDED
    assert (await store.get_run(run.run_id)).status is SimulationRunStatus.SUCCEEDED


async def test_fencing_token_stays_monotonic_across_the_phase_boundary(tmp_path: Path) -> None:
    store = SqliteOperationalStore(tmp_path / "fence.sqlite3")
    await store.initialize()
    scenario = shadow_demo_scenario()
    run = _run(scenario)
    await store.create_run(run)
    first = await store.acquire_execution(run.run_id, "a", uuid4(), lease_seconds=60)
    assert first is not None
    await store.mark_waiting_approval(run.run_id, "a", first.fencing_token, None)
    await store.decide(run.run_id, ApprovalDecision.APPROVED, "approver")
    second = await store.acquire_execution(run.run_id, "b", uuid4(), lease_seconds=60)
    assert second is not None
    assert second.fencing_token > first.fencing_token
    assert second.attempt - second.run.attempt_base == 1


# ---- 5. checkpoint cleanup -------------------------------------------------------------------


async def test_checkpoints_are_dropped_once_waiting_and_resume_rebuilds_them(tmp_path: Path) -> None:
    store = SqliteOperationalStore(tmp_path / "cleanup.sqlite3")
    await store.initialize()
    scenario = shadow_demo_scenario()
    run = _run(scenario)
    await store.create_run(run)
    async with sqlite_langgraph_checkpointer(tmp_path / "cp.sqlite3") as saver:
        worker = _worker(store, scenario, DurableSimulationWorkflow(saver, SECRET), "w")
        assert await worker.run(run.run_id) is WorkerRunResult.WAITING_APPROVAL
        # Pod-local state must not outlive the wait (runs may never be decided); resume rebuilds it.
        assert not await _has_checkpoint(saver, run.run_id, "attack")
        assert not await _has_checkpoint(saver, run.run_id, "remediation")
        await store.decide(run.run_id, ApprovalDecision.APPROVED, "approver")
        assert await worker.run(run.run_id) is WorkerRunResult.SUCCEEDED
        assert not await _has_checkpoint(saver, run.run_id, "attack")
        assert not await _has_checkpoint(saver, run.run_id, "remediation")


async def test_rejected_run_drops_its_checkpoints(tmp_path: Path) -> None:
    store = SqliteOperationalStore(tmp_path / "reject.sqlite3")
    await store.initialize()
    scenario = shadow_demo_scenario()
    run = _run(scenario)
    await store.create_run(run)
    async with sqlite_langgraph_checkpointer(tmp_path / "cp.sqlite3") as saver:
        worker = _worker(store, scenario, DurableSimulationWorkflow(saver, SECRET), "w")
        assert await worker.run(run.run_id) is WorkerRunResult.WAITING_APPROVAL
        await store.decide(run.run_id, ApprovalDecision.REJECTED, "approver")
        assert await worker.run(run.run_id) is WorkerRunResult.REJECTED
        assert not await _has_checkpoint(saver, run.run_id, "attack")
        assert not await _has_checkpoint(saver, run.run_id, "remediation")


class _FailingCleanup(DurableSimulationWorkflow):
    async def discard_checkpoints(self, run_id: UUID) -> None:
        raise OSError("disk full")


async def test_checkpoint_cleanup_failure_never_fails_the_run(tmp_path: Path) -> None:
    store = SqliteOperationalStore(tmp_path / "nofail.sqlite3")
    await store.initialize()
    scenario = shadow_demo_scenario(requires_approval=False)
    run = _run(scenario)
    await store.create_run(run)
    async with sqlite_langgraph_checkpointer(tmp_path / "cp.sqlite3") as saver:
        worker = _worker(store, scenario, _FailingCleanup(saver, SECRET), "w")
        assert await worker.run(run.run_id) is WorkerRunResult.SUCCEEDED


# ---- 6. broker queue namespaces the Redis keys ------------------------------------------------


def _broker(queue_name: str) -> BrokerSettings:
    return BrokerSettings(
        provider=BrokerProvider.REDIS_STREAMS,
        endpoint="redis://broker:6379",
        queue_name=queue_name,
        credential_secret_name="ART_BROKER_SECRET",
    )


def test_worker_redis_keys_use_the_configured_queue_name() -> None:
    settings = _streams_settings(_broker("prod-jobs"))
    assert settings.key_prefix == "prod-jobs"
    assert settings.jobs_stream == "prod-jobs:jobs"
    assert _streams_settings(_broker("staging-jobs")).jobs_stream != settings.jobs_stream


def test_queue_name_outside_the_key_prefix_pattern_fails_closed() -> None:
    with pytest.raises(ValidationError):
        _streams_settings(_broker("team/jobs"))
