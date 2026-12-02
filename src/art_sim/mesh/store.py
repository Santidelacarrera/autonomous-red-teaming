"""Durable-state contract for the mesh (incidents + audit chain) and the in-memory implementation."""

from __future__ import annotations

import asyncio
from collections import defaultdict
from collections.abc import AsyncIterator, Sequence
from contextlib import AbstractAsyncContextManager, asynccontextmanager
from datetime import UTC, datetime
from typing import Protocol
from uuid import UUID

from art_sim.mesh.models import IncidentState
from art_sim.mesh.orchestrator import Incident
from art_sim.security.audit_chain import GENESIS_HASH

#: open (not CLOSED) incidents one organization may hold; closed ones are history and do not count.
MAX_OPEN_INCIDENTS_PER_ORGANIZATION = 5_000


class MeshStoreError(Exception):
    """Storage failed or would break an invariant (sequence gap, bound); callers fail closed."""


class MeshStore(Protocol):
    """Every call is scoped to one organization; there is no cross-tenant read."""

    @property
    def durable(self) -> bool: ...

    def lock(self, organization_id: str) -> AbstractAsyncContextManager[None]:
        """Serialize mutations of one organization across every replica."""

    async def load_open(self, organization_id: str, since: datetime) -> list[Incident]:
        """Incidents that are not CLOSED, plus any touched at or after ``since`` (a superset is allowed)."""

    async def list_incidents(self, organization_id: str, limit: int, offset: int) -> tuple[list[Incident], int]:
        """Most recently updated first, with the organization's total count."""

    async def get_incident(self, organization_id: str, incident_id: UUID) -> Incident | None: ...

    async def audit_tail(self, organization_id: str, after_seq: int | None) -> list[dict[str, object]]:
        """Audit envelopes with ``seq > after_seq`` in order (``None`` = the whole chain)."""

    async def audit_recent(self, organization_id: str, limit: int) -> tuple[list[dict[str, object]], int]:
        """The last ``limit`` envelopes in order, plus the chain's total length (bounded read for reporting)."""

    async def commit(
        self, organization_id: str, incidents: Sequence[Incident], envelopes: Sequence[dict[str, object]]
    ) -> None:
        """Atomically upsert incidents and append audit envelopes that continue the stored chain."""


class InMemoryMeshStore:
    """Process-local store for development and tests. Not shared, not durable."""

    durable = False

    def __init__(self) -> None:
        self._locks: dict[str, asyncio.Lock] = defaultdict(asyncio.Lock)
        self._incidents: dict[str, dict[UUID, tuple[str, IncidentState, datetime]]] = defaultdict(dict)
        self._audit: dict[str, list[dict[str, object]]] = defaultdict(list)

    @asynccontextmanager
    async def lock(self, organization_id: str) -> AsyncIterator[None]:
        async with self._locks[organization_id]:
            yield

    async def load_open(self, organization_id: str, since: datetime) -> list[Incident]:
        rows = self._incidents.get(organization_id, {})
        return [Incident.model_validate_json(j) for j, state, at in rows.values() if state is not IncidentState.CLOSED or at >= since]

    async def list_incidents(self, organization_id: str, limit: int, offset: int) -> tuple[list[Incident], int]:
        rows = sorted(self._incidents.get(organization_id, {}).items(), key=lambda kv: (kv[1][2], str(kv[0])), reverse=True)
        return [Incident.model_validate_json(v[0]) for _, v in rows[offset : offset + limit]], len(rows)

    async def get_incident(self, organization_id: str, incident_id: UUID) -> Incident | None:
        row = self._incidents.get(organization_id, {}).get(incident_id)
        return None if row is None else Incident.model_validate_json(row[0])

    async def audit_tail(self, organization_id: str, after_seq: int | None) -> list[dict[str, object]]:
        chain = self._audit.get(organization_id, [])
        return [dict(e) for e in (chain if after_seq is None else chain[after_seq + 1 :])]

    async def audit_recent(self, organization_id: str, limit: int) -> tuple[list[dict[str, object]], int]:
        chain = self._audit.get(organization_id, [])
        return [dict(e) for e in chain[max(len(chain) - limit, 0) :]], len(chain)

    async def commit(
        self, organization_id: str, incidents: Sequence[Incident], envelopes: Sequence[dict[str, object]]
    ) -> None:
        chain = self._audit[organization_id]
        expected_prev = str(chain[-1]["hash"]) if chain else GENESIS_HASH
        for offset, env in enumerate(envelopes):
            if env["seq"] != len(chain) + offset or (offset == 0 and env["prev"] != expected_prev):
                raise MeshStoreError("audit envelopes do not continue the stored chain")
        if any(i.organization_id != organization_id for i in incidents):
            raise MeshStoreError("incident belongs to another organization")
        rows = self._incidents[organization_id]
        now = datetime.now(UTC)
        for inc in incidents:
            rows[inc.incident_id] = (inc.model_dump_json(), inc.state, now)
        chain.extend(dict(e) for e in envelopes)
