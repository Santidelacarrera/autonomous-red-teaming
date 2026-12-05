"""Thin application services coordinating durable operational contracts for HTTP."""

from __future__ import annotations

import logging
from collections.abc import Awaitable, Callable, Iterable, Mapping
from datetime import UTC, datetime
from hashlib import sha256
from pathlib import Path
from uuid import UUID

from art_sim.compliance import (
    Attestation,
    ComplianceEngine,
    ComplianceReport,
    FilesystemInspector,
    Framework,
    evidence_root_from_environment,
    render_markdown,
    render_pdf,
    report_dict,
)
from art_sim.domain.exceptions import (
    ApprovalRequiredError,
    DependencyOperationError,
    DependencyUnavailableError,
    ResultNotAvailableError,
    WorkerStateError,
)
from art_sim.exposure import ChokePointEngine, ExposureGraph, analyse_exposure
from art_sim.exposure.serialize import exposure_dict
from art_sim.platform.models import AuditEvent, SimulationRun, SimulationRunStatus
from art_sim.platform.ports import OperationalStore
from art_sim.platform.sqlite import CrossOrganizationAccessError, OperationalStoreError
from art_sim.platform.summary import SimulationSummary
from art_sim.remediation.models import ApprovalDecision, ApprovalStatus
from art_sim.security.identity import DEFAULT_ORGANIZATION_ID
from art_sim.worker.models import SimulationArtifacts, SimulationReview, SimulationScenario
from art_sim.worker.ports import SimulationDispatcher


class ScenarioCatalog:
    """Allow-list controlled by application composition, never supplied by HTTP clients."""

    def __init__(self, scenario_ids: tuple[str, ...]) -> None:
        """Require a non-empty, unique set of preconfigured simulation scenarios."""
        if not scenario_ids or len(set(scenario_ids)) != len(scenario_ids):
            raise ValueError("Scenario catalog must contain unique configured scenarios")
        self._scenario_ids = tuple(sorted(scenario_ids))

    def contains(self, scenario_id: str) -> bool:
        """Return whether a client-selected scenario is operationally configured."""
        return scenario_id in self._scenario_ids

    def list(self) -> tuple[str, ...]:
        """Return public scenario identifiers without implementation internals."""
        return self._scenario_ids


Admit = Callable[[tuple[str, ...]], Awaitable[object]]  # quota gate: event ids in, QuotaExceededError out


def _scoped_key(organization_id: str, key: str) -> str:
    """Idempotency keys are caller-chosen, so the organization must be part of the digest (no shared namespace)."""
    return sha256(f"{organization_id}\x00{key}".encode()).hexdigest()


class SimulationService:
    """Coordinate run creation and retrieval without embedding graph or risk logic."""

    def __init__(
        self,
        store: OperationalStore,
        scenarios: ScenarioCatalog,
        workflow_version: str = "v1",
        dispatcher: SimulationDispatcher | None = None,
    ) -> None:
        self._store = store
        self._scenarios = scenarios
        self._workflow_version = workflow_version
        self._dispatcher = dispatcher

    async def create(
        self,
        scenario_id: str,
        actor: str,
        idempotency_key: str | None = None,
        request_id: str | None = None,
        organization_id: str = DEFAULT_ORGANIZATION_ID,
        admit: Admit | None = None,
    ) -> tuple[SimulationRun, bool]:
        """Persist an accepted Shadow scenario; a worker is responsible for actual analysis.

        ``admit`` (quota) runs before anything is persisted, with one deterministic event id per run:
        a replay of the same idempotency key yields the same id, so it is neither charged nor refused.
        """
        if not self._scenarios.contains(scenario_id):
            raise ValueError("Scenario is not configured")
        run = SimulationRun(
            scenario_id=scenario_id,
            graph_version="unresolved",
            workflow_version=self._workflow_version,
            created_by=actor,
            organization_id=organization_id,
            request_id=request_id,
        )
        if idempotency_key is not None:
            if not 8 <= len(idempotency_key) <= 128:
                raise ValueError("Idempotency key is invalid")
            # Idempotency keys are chosen by callers, so they must never be a shared namespace:
            # without the organization in the digest, tenant B reusing tenant A's key would be
            # handed tenant A's run.
            idempotency_key = _scoped_key(organization_id, idempotency_key)
        if admit is not None:
            await admit((f"run:{idempotency_key or run.run_id}",))
        if idempotency_key is None:
            await self._store.create_run(run)
            await self._dispatch_after_commit(run.run_id)
            return run, True
        persisted, created = await self._store.create_run_idempotent(run, idempotency_key)
        # A replay of a run still in CREATED re-dispatches: the first dispatch may have failed after the
        # commit (broker outage), and nothing else would ever pick the run up. Dispatch is deduplicated.
        if created or persisted.status is SimulationRunStatus.CREATED:
            await self._dispatch_after_commit(persisted.run_id)
        return persisted, created

    async def _dispatch_after_commit(self, run_id: UUID) -> None:
        """Publish the committed run; a broker failure must not fail the request.

        The run (and its quota charge) is already durable: a 503 here would make the client retry and
        create a second, separately billed run. The worker's reconciler re-publishes runs left in CREATED.
        """
        if self._dispatcher is None:
            return
        try:
            await self._dispatcher.dispatch(run_id)
        except (WorkerStateError, OperationalStoreError):
            # The worker may advance after the caller observed CREATED. That
            # accepted run needs no new dispatch; preserve errors for a stuck run.
            current = await self._store.get_run(run_id)
            if current.status is SimulationRunStatus.CREATED:
                raise
        except (DependencyUnavailableError, DependencyOperationError):
            logging.getLogger(__name__).warning(
                "Dispatch failed after commit for run %s; the reconciler will re-publish it", run_id, exc_info=True
            )

    async def create_batch(
        self,
        scenario_ids: tuple[str, ...],
        count: int,
        actor: str,
        idempotency_key: str,
        request_id: str | None = None,
        organization_id: str = DEFAULT_ORGANIZATION_ID,
        admit: Admit | None = None,
    ) -> tuple[tuple[SimulationRun, bool], ...]:
        """Create a bounded set of independently durable, idempotent simulations (run, created).

        ``admit`` receives every item's event id at once, so a batch that does not fit creates nothing.
        """
        if not 1 <= count <= 10:
            raise ValueError("Batch count must be between 1 and 10")
        if not scenario_ids or len(scenario_ids) > 10:
            raise ValueError("Batch requires one to ten configured scenarios")
        if any(not self._scenarios.contains(item) for item in scenario_ids):
            raise ValueError("Batch contains a scenario that is not configured")
        if not 8 <= len(idempotency_key) <= 128:
            raise ValueError("Batch idempotency key is invalid")
        items = [
            (
                scenario_ids[index % len(scenario_ids)],
                sha256(f"{idempotency_key}:{scenario_ids[index % len(scenario_ids)]}:{index}".encode()).hexdigest(),
            )
            for index in range(count)
        ]
        if admit is not None:
            await admit(tuple(f"run:{_scoped_key(organization_id, key)}" for _, key in items))
        runs: list[tuple[SimulationRun, bool]] = []
        for scenario_id, item_key in items:
            created = await self.create(
                scenario_id,
                actor,
                item_key,
                request_id,
                organization_id,
            )
            runs.append(created)
        return tuple(runs)

    def scenarios(self) -> tuple[str, ...]:
        """Expose only controlled scenario identifiers to the API adapter."""
        return self._scenarios.list()

    async def summary(self, organization_id: str) -> SimulationSummary:
        return await self._store.simulation_summary(organization_id)

    async def get(self, run_id: str) -> SimulationRun:
        """Retrieve a run through the repository boundary."""
        return await self._store.get_run(UUID(run_id))

    async def get_scoped(self, run_id: str | UUID, organization_id: str) -> SimulationRun:
        """Retrieve a run only when it belongs to ``organization_id``.

        A run owned by another organization is reported exactly like a missing one, so a
        caller cannot use the response to learn which run identifiers exist elsewhere.
        """
        run = await self._store.get_run(UUID(str(run_id)))
        if run.organization_id != organization_id:
            raise CrossOrganizationAccessError("Simulation run does not exist")
        return run

    async def list(
        self,
        limit: int,
        offset: int,
        status: SimulationRunStatus | None,
        organization_id: str | None = None,
    ) -> tuple[SimulationRun, ...]:
        """Return a bounded list through the durable repository, optionally tenant-scoped."""
        return await self._store.list_runs(
            limit=limit, offset=offset, status=status, organization_id=organization_id
        )

    async def events(self, run_id: UUID) -> tuple[AuditEvent, ...]:
        """Return typed, append-only operational events for an authorized audit read."""
        await self._store.get_run(run_id)
        return await self._store.list_events(run_id)


class ApprovalService:
    """Delegate atomic approval semantics to the existing durable coordinator."""

    def __init__(
        self,
        store: OperationalStore,
        dispatcher: SimulationDispatcher | None = None,
    ) -> None:
        self._store = store
        self._dispatcher = dispatcher

    async def decide(
        self,
        run_id: str,
        decision: ApprovalDecision,
        actor: str,
        reason: str,
    ) -> SimulationRun:
        """Commit exactly one decision through repository compare-and-set."""
        try:
            run = await self._store.decide(UUID(run_id), decision, actor, reason)
        except ApprovalRequiredError:
            # A retry after the decision committed but the dispatch failed (broker outage): the run is RESUMING
            # with this very decision, so dispatch again (deduplicated) instead of a 409 that never clears.
            run = await self._store.get_run(UUID(run_id))
            recorded = ApprovalStatus.APPROVED if decision is ApprovalDecision.APPROVED else ApprovalStatus.REJECTED
            if not (
                self._dispatcher is not None
                and run.status is SimulationRunStatus.RESUMING
                and run.approval_status is recorded
                and run.approval_actor == actor
                and run.approval_reason == reason.strip()
            ):
                raise
        if self._dispatcher is not None:
            try:
                await self._dispatcher.dispatch(run.run_id)
            except (WorkerStateError, OperationalStoreError):
                current = await self._store.get_run(run.run_id)
                if current.status not in {
                    SimulationRunStatus.RUNNING, SimulationRunStatus.SUCCEEDED,
                    SimulationRunStatus.FAILED, SimulationRunStatus.REJECTED,
                    SimulationRunStatus.CANCELLED,
                }:
                    raise
        return run


class CancellationService:
    """Coordinate durable cancellation CAS and a cooperative worker signal."""

    def __init__(
        self,
        store: OperationalStore,
        dispatcher: SimulationDispatcher | None = None,
    ) -> None:
        self._store = store
        self._dispatcher = dispatcher

    async def cancel(self, run_id: UUID, actor: str) -> SimulationRun:
        """Request cancellation idempotently without terminating a worker process."""
        run = await self._store.request_cancellation(run_id, actor)
        if self._dispatcher is not None:
            await self._dispatcher.cancel(run_id)
        return run


class SimulationResultService:
    """Read immutable worker artifacts only after durable successful completion."""

    def __init__(self, store: OperationalStore) -> None:
        self._store = store

    async def get(self, run_id: UUID) -> SimulationArtifacts:
        """Return final artifacts or a safe conflict for non-successful lifecycles."""
        run = await self._store.get_run(run_id)
        if run.status is not SimulationRunStatus.SUCCEEDED:
            raise ResultNotAvailableError("Simulation result is not available")
        return await self._store.get_result(run_id)


class SimulationReviewService:
    """Expose the immutable pre-approval package without exposing workflow state."""

    def __init__(self, store: OperationalStore) -> None:
        self._store = store

    async def get(self, run_id: UUID) -> SimulationReview:
        """Return review evidence only after the worker persisted the review gate."""
        run = await self._store.get_run(run_id)
        if not run.review_ready:
            raise ResultNotAvailableError("Simulation review is not available")
        return await self._store.get_review(run_id)


class ExposureService:
    """Compute Choke Points and exposure analytics over a run's Shadow scenario topology.

    The analysis is pure and offline; the topology comes from the operator-configured scenario
    catalog (synthetic fixtures), never from the request. Tenant mediation is enforced by the
    caller loading the run through the organization-scoped path first.
    """

    DATA_SOURCE = "shadow-scenario-fixture"

    def __init__(self, scenarios: tuple[SimulationScenario, ...]) -> None:
        self._scenarios = {scenario.scenario_id: scenario for scenario in scenarios}

    def analyse(self, scenario_id: str) -> dict[str, object]:
        """Return the exposure report for one configured scenario, labelled with its data source."""
        scenario = self._scenarios.get(scenario_id)
        if scenario is None:
            raise ResultNotAvailableError("No topology is configured for this scenario")
        graph = ExposureGraph.build(scenario.graph, entry_points=[scenario.source_asset_id])
        report = ChokePointEngine().analyse(graph)
        body = exposure_dict(graph, report, analyse_exposure(graph))
        return {"data_source": self.DATA_SOURCE, "graph_version": scenario.graph_version, **body}


class ComplianceService:
    """Evidence reports for the supported frameworks (never a certification verdict).

    Attestations and test results are supplied by the operator's composition root; the report is
    platform-level, not tenant data, so it is gated by the admin-only ``compliance:read``.
    """

    def __init__(
        self,
        engine: ComplianceEngine,
        attestations: Iterable[Attestation] = (),
        test_results: Mapping[str, bool] | None = None,
    ) -> None:
        self._engine = engine
        self._attestations = tuple(attestations)
        self._test_results = test_results

    def _assess(self, framework: str | None) -> ComplianceReport:
        frameworks = [Framework(framework)] if framework else None
        return self._engine.assess(
            frameworks=frameworks,
            attestations=self._attestations,
            test_results=self._test_results,
            now=datetime.now(UTC),
        )

    def report(self, framework: str | None = None, *, as_markdown: bool = False) -> dict[str, object]:
        """Assess one framework (or all). Raises ValueError for an unknown framework name."""
        result = self._assess(framework)
        if as_markdown:
            return {"format": "markdown", "content": render_markdown(result)}
        return report_dict(result)

    def report_pdf(self, framework: str | None = None) -> bytes:
        """The same evidence report as a PDF document. Raises ValueError for an unknown framework."""
        return render_pdf(self._assess(framework))


def compliance_service_from_environment(checkout: Path | None = None) -> ComplianceService | None:
    """Evidence reporting only where the artifacts really are; otherwise unavailable, never fabricated.

    ``ART_COMPLIANCE_EVIDENCE_ROOT`` wins. ``checkout`` is a development-only fallback: production passes
    none, because an installed image has no docs/tests to inspect.
    """
    root = evidence_root_from_environment(checkout)
    if root is None:
        logging.getLogger(__name__).warning(
            "Compliance evidence unavailable: set ART_COMPLIANCE_EVIDENCE_ROOT to a directory holding the evidence artifacts"
        )
        return None
    return ComplianceService(ComplianceEngine(FilesystemInspector(root)))
