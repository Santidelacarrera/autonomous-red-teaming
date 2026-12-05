"""Exercise both approval phases through a continuously running broker consumer."""

from __future__ import annotations

import asyncio
from pathlib import Path

import pytest
from redis.asyncio import Redis

from art_sim.adapters.redis_streams_broker import (
    RedisStreamsBrokerTransport,
    RedisStreamsJobConsumer,
    RedisStreamsSettings,
)
from art_sim.api.services import ApprovalService, ScenarioCatalog
from art_sim.observability.telemetry import Tracer
from art_sim.platform.checkpoint import sqlite_langgraph_checkpointer
from art_sim.platform.models import SimulationRun, SimulationRunStatus
from art_sim.platform.sqlite import SqliteOperationalStore
from art_sim.remediation.models import ApprovalDecision, ApprovalStatus, VerificationStatus
from art_sim.worker.dispatcher import BrokerSimulationDispatcher
from art_sim.worker.fixtures import shadow_demo_scenario
from art_sim.worker.jobs import DispatchReceipt, SimulationJobV1
from art_sim.worker.models import SimulationScenario
from art_sim.worker.serve import LoopSettings, consume_loop
from art_sim.worker.shadow import InMemoryScenarioRepository
from art_sim.worker.worker import SimulationWorker
from art_sim.worker.workflow import DurableSimulationWorkflow, WorkflowOutcome


@pytest.mark.parametrize("early_replay", [False, True], ids=["ordinary", "create-replay-race"])
async def test_broker_consumer_resumes_approved_run_without_restarting(
    tmp_path: Path, redis_client: Redis, early_replay: bool,
) -> None:
    store = SqliteOperationalStore(tmp_path / "operations.sqlite3")
    await store.initialize()
    scenario = shadow_demo_scenario()
    run = SimulationRun(
        scenario_id=scenario.scenario_id, graph_version="unresolved",
        workflow_version="worker-v1", created_by="operator", organization_id="acme",
    )
    await store.create_run(run)
    topology = RedisStreamsSettings(key_prefix="approval-journey")
    publisher = RedisStreamsBrokerTransport(redis_client, topology)
    consumer = RedisStreamsJobConsumer(redis_client, "continuous-worker", topology)
    dispatcher = BrokerSimulationDispatcher(store, publisher)
    stop = asyncio.Event()
    premature: list[DispatchReceipt] = []

    class ReplayDuringFirstClaim(DurableSimulationWorkflow):
        async def execute(
            self, run: SimulationRun, scenario: SimulationScenario, tracer: Tracer,
        ) -> WorkflowOutcome:
            if early_replay and run.approval_status is ApprovalStatus.PENDING:
                # The API replay observed CREATED, then raced this first claim. Its
                # dispatch now sees RUNNING and publishes next-attempt=2 too early.
                premature.append(await dispatcher.dispatch(run.run_id))
            return await super().execute(run, scenario, tracer)

    async def await_status(expected: SimulationRunStatus) -> None:
        async with asyncio.timeout(8):
            while (await store.get_run(run.run_id)).status is not expected:
                await asyncio.sleep(0.01)

    async with sqlite_langgraph_checkpointer(tmp_path / "checkpoints.sqlite3") as saver:
        worker = SimulationWorker(
            store, ScenarioCatalog((scenario.scenario_id,)),
            InMemoryScenarioRepository((scenario,)),
            ReplayDuringFirstClaim(saver, b"approval-journey-signing-key-32-bytes"),
            owner_id="continuous-worker",
        )
        loop = asyncio.create_task(consume_loop(
            consumer, worker, stop,
            LoopSettings(max_delivery_attempts=3, extend_visibility_every_seconds=1,
                         visibility_timeout_seconds=300, shutdown_grace_seconds=2,
                         receive_timeout_seconds=0.1),
        ))
        try:
            first = await dispatcher.dispatch(run.run_id)
            assert first.accepted
            await await_status(SimulationRunStatus.WAITING_APPROVAL)
            # Force the premature delivery to settle before the human decides.
            async with asyncio.timeout(8):
                while await redis_client.xlen(topology.jobs_stream):
                    await asyncio.sleep(0.01)
            decision = await ApprovalService(store, dispatcher).decide(
                str(run.run_id), ApprovalDecision.APPROVED, "reviewer",
                "Reviewed the synthetic shadow evidence.",
            )
            assert decision.approval_status is ApprovalStatus.APPROVED
            if premature:
                assert premature[0].message_id != SimulationJobV1.for_run(decision, 2).message_id
            await await_status(SimulationRunStatus.SUCCEEDED)
            result = await store.get_result(run.run_id)
            assert result.approval is not None
            assert result.approval.operator == "reviewer"
            assert result.verification.status is VerificationStatus.VERIFIED
        finally:
            stop.set()
            await asyncio.wait_for(loop, timeout=3)

    events = [event.event_type for event in await store.list_events(run.run_id)]
    assert events.count("simulation.started") == 1
    assert events.count("simulation.resumed") == 1
    assert events.count("simulation.completed") == 1
    assert await redis_client.xlen(topology.jobs_stream) == 0
    assert await redis_client.xlen(topology.dlq_stream) == 0
