"""Accepted operations keep their result if worker advancement races dispatch."""

from __future__ import annotations

from collections.abc import Awaitable
from pathlib import Path
from typing import ClassVar
from uuid import UUID, uuid4

import pytest

from art_sim.api.services import ApprovalService, ScenarioCatalog, SimulationService
from art_sim.domain.exceptions import WorkerStateError
from art_sim.platform.models import SimulationRun, SimulationRunStatus
from art_sim.platform.sqlite import OperationalStoreError, SqliteOperationalStore
from art_sim.remediation.models import ApprovalDecision, ApprovalStatus
from art_sim.worker.jobs import CancellationReceipt, DispatchReceipt
from art_sim.worker.ports import DispatcherScope


class AdvancingDispatcher:
    deployment_scope: ClassVar[DispatcherScope] = DispatcherScope.PROCESS

    def __init__(self, store: SqliteOperationalStore, error_type: type[Exception], advance: bool) -> None:
        self.store, self.error_type, self.advance = store, error_type, advance

    async def dispatch(self, run_id: UUID) -> DispatchReceipt:
        if self.advance:
            assert await self.store.acquire_execution(run_id, "racing-worker", uuid4()) is not None
        raise self.error_type("Dispatch observed a different lifecycle state")

    async def cancel(self, run_id: UUID) -> CancellationReceipt:
        return CancellationReceipt(run_id=run_id, accepted=True)


@pytest.mark.parametrize("error_type", [WorkerStateError, OperationalStoreError])
@pytest.mark.parametrize("advance", [True, False], ids=["worker-advanced", "still-pending"])
@pytest.mark.parametrize("phase", ["create", "approval"])
async def test_committed_dispatch_suppresses_only_verified_worker_advancement(
    tmp_path: Path, error_type: type[Exception], advance: bool, phase: str,
) -> None:
    store = SqliteOperationalStore(tmp_path / "operations.sqlite3")
    await store.initialize()
    dispatcher = AdvancingDispatcher(store, error_type, advance)
    operation: Awaitable[tuple[SimulationRun, bool] | SimulationRun]
    if phase == "create":
        operation = SimulationService(store, ScenarioCatalog(("shadow-demo",)), dispatcher=dispatcher).create(
            "shadow-demo", "operator", idempotency_key="committed-create-race",
        )
    else:
        pending = SimulationRun(
            scenario_id="shadow-demo", graph_version="unresolved", workflow_version="worker-v1",
            created_by="operator", status=SimulationRunStatus.WAITING_APPROVAL,
        )
        await store.create_run(pending)
        operation = ApprovalService(store, dispatcher).decide(
            str(pending.run_id), ApprovalDecision.APPROVED, "reviewer", "Reviewed the fictional evidence.",
        )
    if not advance:
        with pytest.raises(error_type):
            await operation
        return
    result = await operation
    if isinstance(result, tuple):
        run, created = result
        assert created is True
    else:
        run = result
        assert run.approval_status is ApprovalStatus.APPROVED
    assert (await store.get_run(run.run_id)).status is SimulationRunStatus.RUNNING
