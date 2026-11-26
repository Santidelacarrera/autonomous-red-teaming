"""Application service: serializes, persists and recovers mesh workflows for the API."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from datetime import UTC, datetime, timedelta
from typing import Any, TypedDict, TypeVar
from uuid import UUID

from art_sim.intel.attack_catalog import FileAttackSource
from art_sim.mesh.audit import MeshAuditTrail
from art_sim.mesh.models import Approval, IncidentState
from art_sim.mesh.orchestrator import Incident, InvalidIncidentState, MeshOrchestrator
from art_sim.mesh.report import build_report
from art_sim.mesh.store import MeshStore

APPROVAL_TTL = timedelta(minutes=15)
R = TypeVar("R")


class AuditReport(TypedDict):
    intact: bool
    total: int
    events: list[dict[str, Any]]


class MeshNotConfigured(Exception):
    """The organization has no authorised connector/policy: nothing may run."""


class IncidentNotFound(Exception):
    """No such incident in the caller's organization."""


class MeshService:
    def __init__(
        self,
        store: MeshStore,
        factory: Callable[[str], MeshOrchestrator | None],
        data_source: str = "unspecified",
        attack: FileAttackSource | None = None,
        attack_map: Mapping[str, tuple[str, ...]] | None = None,
    ) -> None:
        self._store = store
        self._attack = attack
        self._attack_map = dict(attack_map or {})
        self._data_source = data_source
        self._factory = factory
        self._orchestrators: dict[str, MeshOrchestrator] = {}

    @property
    def durable(self) -> bool:
        return self._store.durable

    # -- reads (never need a connector) -------------------------------------------------------
    async def incidents(self, organization_id: str) -> list[Incident]:
        found, _ = await self._store.load(organization_id)
        return sorted(found, key=lambda i: str(i.incident_id))

    async def incident(self, organization_id: str, incident_id: UUID) -> Incident:
        for inc in await self.incidents(organization_id):
            if inc.incident_id == incident_id:
                return inc
        raise IncidentNotFound

    async def audit(self, organization_id: str, limit: int) -> AuditReport:
        _, envelopes = await self._store.load(organization_id)
        probe = MeshAuditTrail()
        try:
            probe.replace(organization_id, envelopes)
            intact = True
        except Exception:  # noqa: BLE001 - a broken chain is reported, never hidden
            intact = False
        return AuditReport(intact=intact, total=len(envelopes), events=envelopes[-limit:])

    async def report(self, organization_id: str, now: datetime | None = None) -> dict[str, Any]:
        incidents = await self.incidents(organization_id)
        audit = await self.audit(organization_id, 1)
        return build_report(organization_id, incidents, audit, self._data_source, now or datetime.now(UTC), self._attack_for)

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
        return await self._mutate(organization_id, lambda o: o.scan(asset_id, now))

    async def approve(
        self, organization_id: str, incident_id: UUID, approver_subject: str, artifact_sha256: str,
        now: datetime | None = None,
    ) -> Incident:
        when = now or datetime.now(UTC)

        def run(orch: MeshOrchestrator) -> Incident:
            inc = _find(orch, incident_id)
            art = inc.artifact
            if art is None or inc.state is not IncidentState.AWAITING_APPROVAL:
                raise InvalidIncidentState(f"incident is {inc.state.value}, not awaiting approval")
            approval = Approval(
                organization_id=organization_id,
                approver=f"user:{approver_subject}",  # identity comes from the token, never the body
                artifact_sha256=artifact_sha256,
                asset_id=art.asset_id,
                environment=art.environment,
                granted_at=when,
                expires_at=when + APPROVAL_TTL,
            )
            return orch.approve(incident_id, approval, when)

        return await self._mutate(organization_id, run)

    async def reject(self, organization_id: str, incident_id: UUID, approver_subject: str,
                     now: datetime | None = None) -> Incident:
        def run(orch: MeshOrchestrator) -> Incident:
            _find(orch, incident_id)
            return orch.reject(incident_id, f"user:{approver_subject}", now)

        return await self._mutate(organization_id, run)

    async def monitor(self, organization_id: str, incident_id: UUID, now: datetime | None = None) -> Incident:
        def run(orch: MeshOrchestrator) -> Incident:
            _find(orch, incident_id)
            return orch.monitor(incident_id, now)

        return await self._mutate(organization_id, run)

    async def _mutate(self, organization_id: str, action: Callable[[MeshOrchestrator], R]) -> R:
        orch = self._orchestrators.get(organization_id) or self._factory(organization_id)
        if orch is None or orch.organization_id != organization_id:
            raise MeshNotConfigured
        self._orchestrators[organization_id] = orch
        async with self._store.lock(organization_id):
            stored, envelopes = await self._store.load(organization_id)
            orch.load_state(stored, envelopes)
            before = {i.incident_id: i.model_dump_json() for i in stored}
            try:
                return action(orch)
            finally:  # record what really happened, even if the action raised half-way
                changed = [i for i in orch.incidents.values() if before.get(i.incident_id) != i.model_dump_json()]
                new = orch.audit.export(organization_id)[len(envelopes):]
                if changed or new:
                    await self._store.commit(organization_id, changed, new)


def _find(orch: MeshOrchestrator, incident_id: UUID) -> Incident:
    try:
        return orch.incidents[incident_id]
    except KeyError:
        raise IncidentNotFound from None
