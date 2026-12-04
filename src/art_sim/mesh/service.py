"""Application service: serializes, persists and recovers mesh workflows for the API.

A mutation does **not** reload an organization's whole history. Under the per-organization lock it
reads only the open (and recently touched) incidents and the audit envelopes after a head it has
already verified; the entire chain is re-verified from genesis on the first mutation after a start
and then every ``VERIFY_INTERVAL`` seconds. Any chain that fails verification blocks the mutation.
"""

from __future__ import annotations

import re
import time
from collections.abc import Callable, Mapping
from datetime import UTC, datetime, timedelta
from typing import Any, TypedDict, TypeVar
from uuid import UUID

from art_sim.intel.attack_catalog import FileAttackSource
from art_sim.mesh.audit import AuditUnavailable, Head, head_of, verify_envelopes
from art_sim.mesh.models import Approval, IncidentState
from art_sim.mesh.orchestrator import Incident, InvalidIncidentState, MeshOrchestrator
from art_sim.mesh.report import build_report
from art_sim.mesh.store import MAX_OPEN_INCIDENTS_PER_ORGANIZATION, MeshStore, MeshStoreError

APPROVAL_TTL = timedelta(minutes=15)
VERIFY_INTERVAL = 900.0  # seconds between full audit-chain verifications per organization
REPORT_INCIDENT_LIMIT = 1_000
_DEFAULT_WINDOW = timedelta(hours=24)
_APPROVER = re.compile(r"^[A-Za-z0-9._@:+|\-]{1,128}$")
R = TypeVar("R")


class AuditReport(TypedDict):
    intact: bool
    total: int
    events: list[dict[str, Any]]


class MeshNotConfigured(Exception):
    """The organization has no authorised connector/policy: nothing may run."""


class IncidentNotFound(Exception):
    """No such incident in the caller's organization."""


class ApproverRejected(Exception):
    """The authenticated subject cannot be recorded safely as an approver identity."""


def _approver(subject: str) -> str:
    if not _APPROVER.fullmatch(subject):
        raise ApproverRejected
    return f"user:{subject}"


class MeshService:
    def __init__(
        self,
        store: MeshStore,
        factory: Callable[[str], MeshOrchestrator | None],
        data_source: str = "unspecified",
        attack: FileAttackSource | None = None,
        attack_map: Mapping[str, tuple[str, ...]] | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._store = store
        self._attack = attack
        self._attack_map = dict(attack_map or {})
        self._data_source = data_source
        self._factory = factory
        self._clock = clock
        self._orchestrators: dict[str, MeshOrchestrator] = {}
        self._verified: dict[str, tuple[Head | None, float]] = {}  # org -> (verified head, when fully verified)

    @property
    def durable(self) -> bool:
        return self._store.durable

    # -- reads (never need a connector) -------------------------------------------------------
    async def incidents(self, organization_id: str, limit: int = 100, offset: int = 0) -> tuple[list[Incident], int]:
        return await self._store.list_incidents(organization_id, limit, offset)

    async def incident(self, organization_id: str, incident_id: UUID) -> Incident:
        found = await self._store.get_incident(organization_id, incident_id)
        if found is None:
            raise IncidentNotFound
        return found

    def status(self, organization_id: str, now: datetime | None = None) -> dict[str, Any]:
        """What the organization may do right now (policy scope and expiry), without touching any asset."""
        when = now or datetime.now(UTC)
        orch = self._orchestrators.get(organization_id) or self._factory(organization_id)
        base: dict[str, Any] = {"organization_id": organization_id, "data_source": self._data_source}
        if orch is None or orch.organization_id != organization_id or orch.policy is None:
            return {**base, "configured": False, "policy": None}
        self._orchestrators[organization_id] = orch
        policy = orch.policy
        remaining = int((policy.expires_at - when).total_seconds() // 60)
        return {
            **base,
            "configured": True,
            "policy": {
                "version": policy.version,
                "expires_at": policy.expires_at.isoformat(),
                "expired": remaining <= 0,
                "minutes_remaining": max(remaining, 0),
                "allowed_assets": sorted(policy.allowed_assets),
                "allowed_environments": sorted(policy.allowed_environments),
                "allowed_keys": sorted(policy.allowed_keys),
                "automatic_risk_ceiling": policy.auto_max_risk.name.lower(),
                "automatic_execution_enabled": policy.allow_automatic_execution,
                "autonomy_level": 3 if policy.allow_automatic_execution else 2,
                "auto_rollback": policy.auto_rollback,
                "execution_limit": {"max": policy.max_executions_per_asset, "window_minutes": policy.execution_window_minutes},
                "observation_window_minutes": policy.observation_window_minutes,
                "max_validation_age_minutes": policy.max_validation_age_minutes,
            },
        }

    async def audit(self, organization_id: str, limit: int) -> AuditReport:
        # Integrity comes from the incrementally verified head (full re-verification at most every
        # VERIFY_INTERVAL), so reporting reads the last ``limit`` envelopes, never the whole chain.
        try:
            await self._verified_head(organization_id)
            intact = True
        except AuditUnavailable:
            intact = False
        events, total = await self._store.audit_recent(organization_id, limit)
        return AuditReport(intact=intact, total=total, events=events)

    async def report(self, organization_id: str, now: datetime | None = None) -> dict[str, Any]:
        incidents, total = await self._store.list_incidents(organization_id, REPORT_INCIDENT_LIMIT, 0)
        audit = await self.audit(organization_id, 1)
        return build_report(
            organization_id, incidents, audit, self._data_source, now or datetime.now(UTC), self._attack_for, total
        )

    def _attack_for(self, rule_id: str) -> dict[str, Any]:
        """Resolve the operator's rule->technique mapping against the loaded catalog; never fill gaps."""
        ids = self._attack_map.get(rule_id, ())
        catalog = self._attack.catalog() if self._attack is not None else None
        if catalog is None:
            return {"catalog_version": None, "mapped": [], "unresolved": [], "unverified": list(ids)}
        mapped, unresolved = [], []
        for technique_id in ids:
            technique = catalog.get(technique_id)
            if technique is None:
                unresolved.append(technique_id)
            else:
                mapped.append({
                    "technique_id": technique.technique_id, "name": technique.name, "tactics": list(technique.tactics),
                    "url": technique.url, "deprecated": technique.deprecated,
                })
        return {"catalog_version": catalog.version, "mapping_source": "operator-asserted", "mapped": mapped,
                "unresolved": unresolved, "unverified": []}

    # -- mutations ---------------------------------------------------------------------------------
    async def scan(self, organization_id: str, asset_id: str, now: datetime | None = None) -> list[Incident]:
        def run(orch: MeshOrchestrator) -> list[Incident]:
            open_now = sum(1 for i in orch.incidents.values() if i.state is not IncidentState.CLOSED)
            if open_now >= MAX_OPEN_INCIDENTS_PER_ORGANIZATION:
                raise MeshStoreError("open incident bound reached; resolve or close incidents first")
            return orch.scan(asset_id, now)

        return await self._mutate(organization_id, run, now)

    async def approve(
        self, organization_id: str, incident_id: UUID, approver_subject: str, artifact_sha256: str,
        now: datetime | None = None,
    ) -> Incident:
        when = now or datetime.now(UTC)
        approver = _approver(approver_subject)  # identity comes from the token, never the request body

        def run(orch: MeshOrchestrator) -> Incident:
            inc = _find(orch, incident_id)
            art = inc.artifact
            if art is None or inc.state is not IncidentState.AWAITING_APPROVAL:
                raise InvalidIncidentState(f"incident is {inc.state.value}, not awaiting approval")
            approval = Approval(
                organization_id=organization_id,
                approver=approver,
                artifact_sha256=artifact_sha256,
                asset_id=art.asset_id,
                environment=art.environment,
                granted_at=when,
                expires_at=when + APPROVAL_TTL,
            )
            return orch.approve(incident_id, approval, when)

        return await self._mutate(organization_id, run, when)

    async def reject(self, organization_id: str, incident_id: UUID, approver_subject: str,
                     now: datetime | None = None) -> Incident:
        approver = _approver(approver_subject)

        def run(orch: MeshOrchestrator) -> Incident:
            _find(orch, incident_id)
            return orch.reject(incident_id, approver, now)

        return await self._mutate(organization_id, run, now)

    async def close(self, organization_id: str, incident_id: UUID, approver_subject: str,
                    now: datetime | None = None) -> Incident:
        approver = _approver(approver_subject)

        def run(orch: MeshOrchestrator) -> Incident:
            _find(orch, incident_id)
            return orch.close(incident_id, approver, now)

        return await self._mutate(organization_id, run, now)

    async def monitor(self, organization_id: str, incident_id: UUID, now: datetime | None = None) -> Incident:
        def run(orch: MeshOrchestrator) -> Incident:
            _find(orch, incident_id)
            return orch.monitor(incident_id, now)

        return await self._mutate(organization_id, run, now)

    async def _verified_head(self, organization_id: str) -> Head | None:
        """The audit head to continue from; re-verifies the whole chain when the last full check is stale."""
        cached = self._verified.get(organization_id)
        if cached is not None and self._clock() - cached[1] < VERIFY_INTERVAL:
            tail = await self._store.audit_tail(organization_id, None if cached[0] is None else cached[0][0])
            if not verify_envelopes(tail, cached[0]):
                raise AuditUnavailable("stored audit chain failed verification")
            head = head_of(tail, cached[0])
            self._verified[organization_id] = (head, cached[1])
            return head
        full = await self._store.audit_tail(organization_id, None)
        if not verify_envelopes(full):
            self._verified.pop(organization_id, None)
            raise AuditUnavailable("stored audit chain failed verification")
        head = head_of(full)
        self._verified[organization_id] = (head, self._clock())
        return head

    async def _mutate(self, organization_id: str, action: Callable[[MeshOrchestrator], R], now: datetime | None = None) -> R:
        orch = self._orchestrators.get(organization_id) or self._factory(organization_id)
        if orch is None or orch.organization_id != organization_id:
            raise MeshNotConfigured
        self._orchestrators[organization_id] = orch
        try:
            return await self._locked_mutate(organization_id, orch, action, now)
        except BaseException:
            # The cached head may name envelopes whose transaction never committed: verify afresh next time.
            self._verified.pop(organization_id, None)
            raise

    async def _locked_mutate(
        self, organization_id: str, orch: MeshOrchestrator, action: Callable[[MeshOrchestrator], R], now: datetime | None,
    ) -> R:
        async with self._store.lock(organization_id):
            head = await self._verified_head(organization_id)
            window = timedelta(minutes=orch.policy.execution_window_minutes) if orch.policy else _DEFAULT_WINDOW
            stored = await self._store.load_open(organization_id, (now or datetime.now(UTC)) - window)
            orch.load_state(stored, head)
            before = {i.incident_id: i.model_dump_json() for i in stored}
            try:
                return action(orch)
            except Exception as exc:
                # An exception (connector outage, bug) must not leave a workflow in a transient state that
                # cannot be closed: block what this action touched, then let the error propagate.
                for touched in orch.incidents.values():
                    if before.get(touched.incident_id) != touched.model_dump_json():
                        orch.block_interrupted(touched, type(exc).__name__, now)
                raise
            finally:  # record what really happened, even if the action raised half-way
                changed = [i for i in orch.incidents.values() if before.get(i.incident_id) != i.model_dump_json()]
                new = orch.audit.export(organization_id)
                if changed or new:
                    await self._store.commit(organization_id, changed, new)
                    # keep the last full-verification time; a concurrent failed audit() may have dropped the entry
                    self._verified[organization_id] = (head_of(new, head), self._verified.get(organization_id, (None, 0.0))[1])


def _find(orch: MeshOrchestrator, incident_id: UUID) -> Incident:
    try:
        return orch.incidents[incident_id]
    except KeyError:
        raise IncidentNotFound from None
