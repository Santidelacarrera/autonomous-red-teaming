"""Tenant-scoped atomic storage contract; immutable source events and rule detections."""

from __future__ import annotations

import asyncio
from collections import Counter, defaultdict
from collections.abc import AsyncIterator, Sequence
from contextlib import AbstractAsyncContextManager, asynccontextmanager
from typing import Protocol, TypeVar
from uuid import UUID

from pydantic import BaseModel

from art_sim.detection.models import (
    Detection,
    DetectionSnapshot,
    IncidentStatus,
    ReplayRecord,
    SecurityIncident,
    StoredEvent,
)

MAX_EVENTS_PER_ORGANIZATION = 20_000
MAX_DETECTIONS_PER_ORGANIZATION = 5_000
MAX_INCIDENTS_PER_ORGANIZATION = 5_000
MAX_RETAINED_BYTES = 32 * 1024 * 1024
MAX_REPLAY_RECORDS = 500_000
T = TypeVar("T", bound=BaseModel)


async def _copies(rows: Sequence[T]) -> list[T]:
    return await asyncio.to_thread(lambda: [type(row).model_validate_json(row.model_dump_json()) for row in rows])


def retained_bytes(events: Sequence[StoredEvent], detections: Sequence[Detection], incidents: Sequence[SecurityIncident]) -> int:
    return sum(len(row.model_dump_json().encode("utf-8")) for rows in (events, detections, incidents) for row in rows)


class DetectionStoreError(Exception):
    """The store could not preserve its data or transaction invariants."""


class DetectionConflictError(DetectionStoreError):
    """A reused immutable ID changed content or an incident CAS lost its expected version."""


class DetectionLimitError(DetectionStoreError):
    """Explicit retention capacity was reached; replay IDs are never silently discarded."""


class DetectionStore(Protocol):
    @property
    def durable(self) -> bool: ...

    def lock(self, organization_id: str) -> AbstractAsyncContextManager[None]:
        """Serialize one tenant across snapshot and atomic commit, across all replicas."""

    async def snapshot(self, organization_id: str) -> DetectionSnapshot: ...

    async def events_page(self, organization_id: str, limit: int, offset: int) -> tuple[list[StoredEvent], int]: ...

    async def detections_page(self, organization_id: str, limit: int, offset: int) -> tuple[list[Detection], int]: ...

    async def incidents_page(self, organization_id: str, limit: int, offset: int, status: IncidentStatus | None) -> tuple[list[SecurityIncident], int]: ...

    async def get_incident(self, organization_id: str, incident_id: UUID) -> SecurityIncident | None: ...

    async def incident_snapshot(self, organization_id: str, incident_id: UUID) -> DetectionSnapshot: ...

    async def counts(self, organization_id: str) -> tuple[int, int, dict[IncidentStatus, int]]: ...

    async def replay_records(self, organization_id: str, event_ids: tuple[UUID, ...]) -> dict[UUID, ReplayRecord]: ...

    async def retention_usage(self, organization_id: str) -> dict[str, int]: ...

    async def commit(
        self, organization_id: str, events: Sequence[StoredEvent],
        detections: Sequence[Detection], incidents: Sequence[SecurityIncident],
    ) -> None:
        """Insert immutable events/detections, CAS incidents (new version 1, update old+1).

        Identical immutable replays are no-ops; changed payloads conflict. Enforce all
        caps atomically; a refusal changes nothing. Service mutations hold lock().
        """


class InMemoryDetectionStore:
    """Development-only adapter. Returns deep validated copies, not shared mutable objects."""

    durable = False

    def __init__(self) -> None:
        self._locks: dict[str, asyncio.Lock] = defaultdict(asyncio.Lock)
        self._events: dict[str, dict[UUID, StoredEvent]] = defaultdict(dict)
        self._detections: dict[str, dict[UUID, Detection]] = defaultdict(dict)
        self._incidents: dict[str, dict[UUID, SecurityIncident]] = defaultdict(dict)
        self._replays: dict[str, dict[UUID, ReplayRecord]] = defaultdict(dict)

    @asynccontextmanager
    async def lock(self, organization_id: str) -> AsyncIterator[None]:
        async with self._locks[organization_id]:
            yield

    async def snapshot(self, organization_id: str) -> DetectionSnapshot:
        captured = DetectionSnapshot(
            events=tuple(self._events.get(organization_id, {}).values()),
            detections=tuple(self._detections.get(organization_id, {}).values()),
            incidents=tuple(self._incidents.get(organization_id, {}).values()),
        )
        return await asyncio.to_thread(lambda: DetectionSnapshot.model_validate_json(captured.model_dump_json()))

    async def events_page(self, organization_id: str, limit: int, offset: int) -> tuple[list[StoredEvent], int]:
        rows = sorted(self._events.get(organization_id, {}).values(), key=lambda row: (row.event.occurred_at, str(row.event.event_id)), reverse=True)
        return await _copies(rows[offset:offset + limit]), len(rows)

    async def detections_page(self, organization_id: str, limit: int, offset: int) -> tuple[list[Detection], int]:
        rows = sorted(self._detections.get(organization_id, {}).values(), key=lambda row: (row.observed_at, str(row.detection_id)), reverse=True)
        return await _copies(rows[offset:offset + limit]), len(rows)

    async def incidents_page(self, organization_id: str, limit: int, offset: int, status: IncidentStatus | None) -> tuple[list[SecurityIncident], int]:
        rows = sorted((row for row in self._incidents.get(organization_id, {}).values() if status is None or row.status is status),
                      key=lambda row: (row.updated_at, str(row.incident_id)), reverse=True)
        return await _copies(rows[offset:offset + limit]), len(rows)

    async def get_incident(self, organization_id: str, incident_id: UUID) -> SecurityIncident | None:
        row = self._incidents.get(organization_id, {}).get(incident_id)
        return (await _copies((row,)))[0] if row is not None else None

    async def incident_snapshot(self, organization_id: str, incident_id: UUID) -> DetectionSnapshot:
        incident = self._incidents.get(organization_id, {}).get(incident_id)
        if incident is None:
            return DetectionSnapshot()
        event_ids = {*incident.event_ids, incident.verification_event_id}
        snapshot = DetectionSnapshot(
            incidents=(incident,),
            events=tuple(row for row in self._events.get(organization_id, {}).values() if row.event.event_id in event_ids),
            detections=tuple(row for row in self._detections.get(organization_id, {}).values() if row.detection_id in incident.detection_ids),
        )
        return await asyncio.to_thread(lambda: DetectionSnapshot.model_validate_json(snapshot.model_dump_json()))

    async def counts(self, organization_id: str) -> tuple[int, int, dict[IncidentStatus, int]]:
        counts = Counter(row.status for row in self._incidents.get(organization_id, {}).values())
        return len(self._events.get(organization_id, {})), len(self._detections.get(organization_id, {})), dict(counts)

    async def replay_records(self, organization_id: str, event_ids: tuple[UUID, ...]) -> dict[UUID, ReplayRecord]:
        if len(event_ids) > 100:
            raise ValueError("Replay lookups are bounded to one event batch")
        records = self._replays.get(organization_id, {})
        return {identifier: records[identifier] for identifier in event_ids if identifier in records}

    async def retention_usage(self, organization_id: str) -> dict[str, int]:
        captured = (tuple(self._events.get(organization_id, {}).values()), tuple(self._detections.get(organization_id, {}).values()), tuple(self._incidents.get(organization_id, {}).values()))
        replay_ids = len(self._replays.get(organization_id, {}))
        return {"retained_bytes": await asyncio.to_thread(retained_bytes, *captured), "replay_ids": replay_ids}

    async def commit(
        self, organization_id: str, events: Sequence[StoredEvent],
        detections: Sequence[Detection], incidents: Sequence[SecurityIncident],
    ) -> None:
        staged_events = dict(self._events.get(organization_id, {}))
        staged_detections = dict(self._detections.get(organization_id, {}))
        staged_incidents = dict(self._incidents.get(organization_id, {}))
        for event in events:
            if event.event.event_id in self._replays.get(organization_id, {}):
                raise DetectionConflictError("Archived event IDs require the governed restore operation")
            prior = staged_events.get(event.event.event_id)
            if prior is not None and (
                prior.content_sha256 != event.content_sha256 or prior.collector_id != event.collector_id
            ):
                raise DetectionConflictError("Telemetry event ID conflicts with stored evidence")
            if prior is None:
                staged_events[event.event.event_id] = event
        for detection in detections:
            prior_detection = staged_detections.get(detection.detection_id)
            if prior_detection is not None and prior_detection != detection:
                raise DetectionConflictError("Detection ID conflicts with stored evidence")
            staged_detections[detection.detection_id] = detection
        for incident in incidents:
            prior_incident = staged_incidents.get(incident.incident_id)
            expected = 1 if prior_incident is None else prior_incident.version + 1
            if incident.version != expected:
                raise DetectionConflictError("Incident version changed; reload before updating")
            staged_incidents[incident.incident_id] = incident
        if (
            len(staged_events) > MAX_EVENTS_PER_ORGANIZATION
            or len(staged_detections) > MAX_DETECTIONS_PER_ORGANIZATION
            or len(staged_incidents) > MAX_INCIDENTS_PER_ORGANIZATION
        ):
            raise DetectionLimitError("Detection retention capacity reached")
        size = await asyncio.to_thread(retained_bytes, tuple(staged_events.values()), tuple(staged_detections.values()), tuple(staged_incidents.values()))
        if size > MAX_RETAINED_BYTES:
            raise DetectionLimitError("Security evidence byte capacity reached")
        self._events[organization_id] = staged_events
        self._detections[organization_id] = staged_detections
        self._incidents[organization_id] = staged_incidents
