"""Durable defensive telemetry and incident state behind PostgreSQL tenant RLS.

One tenant advisory lock and one database transaction cover service snapshot,
correlation and commit. The application scope settings protect accidental missing
filters, not arbitrary SQL access by someone holding trusted database credentials.
Events and detections are immutable; incident updates use a version compare-and-set.
"""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator, Sequence
from contextlib import asynccontextmanager
from contextvars import ContextVar
from typing import Any, ClassVar, TypeVar
from uuid import UUID

import asyncpg
from pydantic import BaseModel, ValidationError

from art_sim.adapters.postgres_store import COORDINATOR_SERVER_SETTINGS, DB_ERRORS
from art_sim.detection.models import (
    Detection,
    DetectionSnapshot,
    IncidentStatus,
    ReplayRecord,
    SecurityIncident,
    StoredEvent,
)
from art_sim.detection.store import (
    MAX_DETECTIONS_PER_ORGANIZATION,
    MAX_EVENTS_PER_ORGANIZATION,
    MAX_INCIDENTS_PER_ORGANIZATION,
    MAX_RETAINED_BYTES,
    DetectionConflictError,
    DetectionLimitError,
    DetectionStoreError,
)

_SCOPE = "SELECT set_config('app.scope','tenant',true), set_config('app.organization_id',$1,true)"
_TABLES = ("security_events", "security_detections", "security_incidents", "security_replay_tombstones", "security_retention_receipts")
T = TypeVar("T", bound=BaseModel)


class PostgresDetectionStore:
    """DetectionStore adapter. Mutations are valid only inside this instance's lock()."""

    durable: ClassVar[bool] = True

    def __init__(self, pool: asyncpg.Pool) -> None:
        self._pool = pool
        self._held: ContextVar[tuple[str, Any, asyncio.Task[Any]] | None] = ContextVar(
            "detection_lock_connection", default=None,
        )

    def _owned(self, organization_id: str) -> Any | None:
        held = self._held.get()
        if held is None:
            return None
        if held[0] != organization_id or held[2] is not asyncio.current_task():
            raise DetectionStoreError("Detection transaction cannot cross organizations or tasks")
        return held[1]

    def connection_for_inventory(self, organization_id: str) -> Any | None:
        """Internal composition hook; never widens tenant or shares a transaction with another task."""
        return self._owned(organization_id)

    @asynccontextmanager
    async def lock(self, organization_id: str) -> AsyncIterator[None]:
        if self._held.get() is not None:
            raise DetectionStoreError("Detection transactions cannot be nested or shared across tasks")
        task = asyncio.current_task()
        if task is None:
            raise DetectionStoreError("Detection transaction requires an owning task")
        try:
            async with self._pool.acquire() as conn, conn.transaction():
                await conn.execute(_SCOPE, organization_id)
                await conn.execute("SELECT set_config('lock_timeout','30000ms',true)")
                await conn.execute(
                    "SELECT pg_advisory_xact_lock(hashtextextended($1,0))",
                    f"security-detection:{organization_id}",
                )
                token = self._held.set((organization_id, conn, task))
                try:
                    yield
                finally:
                    self._held.reset(token)
        except DB_ERRORS as exc:
            raise DetectionStoreError("Detection transaction is unavailable") from exc

    @asynccontextmanager
    async def _read_connection(self, organization_id: str) -> AsyncIterator[Any]:
        held = self._owned(organization_id)
        if held is not None:
            yield held
            return
        async with self._pool.acquire() as conn, conn.transaction(isolation="repeatable_read", readonly=True):
            await conn.execute(_SCOPE, organization_id)
            yield conn

    async def snapshot(self, organization_id: str) -> DetectionSnapshot:
        try:
            async with self._read_connection(organization_id) as conn:
                events = await conn.fetch(
                    "SELECT body::text AS body FROM security_events WHERE organization_id=$1 "
                    "ORDER BY occurred_at,event_id LIMIT $2", organization_id, MAX_EVENTS_PER_ORGANIZATION + 1,
                )
                detections = await conn.fetch(
                    "SELECT body::text AS body FROM security_detections WHERE organization_id=$1 "
                    "ORDER BY observed_at,detection_id LIMIT $2", organization_id, MAX_DETECTIONS_PER_ORGANIZATION + 1,
                )
                incidents = await conn.fetch(
                    "SELECT body::text AS body FROM security_incidents WHERE organization_id=$1 "
                    "ORDER BY updated_at,incident_id LIMIT $2", organization_id, MAX_INCIDENTS_PER_ORGANIZATION + 1,
                )
            if (
                len(events) > MAX_EVENTS_PER_ORGANIZATION or len(detections) > MAX_DETECTIONS_PER_ORGANIZATION
                or len(incidents) > MAX_INCIDENTS_PER_ORGANIZATION
            ):
                raise DetectionLimitError("Detection retention capacity exceeded")
            return await asyncio.to_thread(_snapshot, events, detections, incidents)
        except ValidationError as exc:
            raise DetectionStoreError("Detection state contains invalid evidence") from exc
        except DB_ERRORS as exc:
            raise DetectionStoreError("Detection state could not be read") from exc

    async def _page(
        self, organization_id: str, query: str, count_query: str, model: type[T],
        values: tuple[object, ...], count_values: tuple[object, ...],
    ) -> tuple[list[T], int]:
        """The page and its total share one tenant repeatable-read snapshot."""
        try:
            async with self._read_connection(organization_id) as conn:
                total = int(await conn.fetchval(count_query, *count_values))
                rows = await conn.fetch(query, *values)
            parsed = await asyncio.to_thread(lambda: [model.model_validate_json(row["body"]) for row in rows])
            return parsed, total
        except ValidationError as exc:
            raise DetectionStoreError("Detection page contains invalid evidence") from exc
        except DB_ERRORS as exc:
            raise DetectionStoreError("Detection page could not be read") from exc

    async def events_page(self, organization_id: str, limit: int, offset: int) -> tuple[list[StoredEvent], int]:
        return await self._page(
            organization_id,
            "SELECT body::text AS body FROM security_events WHERE organization_id=$1 ORDER BY occurred_at DESC,event_id DESC LIMIT $2 OFFSET $3",
            "SELECT count(*) FROM security_events WHERE organization_id=$1", StoredEvent,
            (organization_id, limit, offset), (organization_id,),
        )

    async def detections_page(self, organization_id: str, limit: int, offset: int) -> tuple[list[Detection], int]:
        return await self._page(
            organization_id,
            "SELECT body::text AS body FROM security_detections WHERE organization_id=$1 ORDER BY observed_at DESC,detection_id DESC LIMIT $2 OFFSET $3",
            "SELECT count(*) FROM security_detections WHERE organization_id=$1", Detection,
            (organization_id, limit, offset), (organization_id,),
        )

    async def incidents_page(self, organization_id: str, limit: int, offset: int, status: IncidentStatus | None) -> tuple[list[SecurityIncident], int]:
        selected = status.value if status is not None else None
        return await self._page(
            organization_id,
            "SELECT body::text AS body FROM security_incidents WHERE organization_id=$1 AND ($4::text IS NULL OR status=$4) ORDER BY updated_at DESC,incident_id DESC LIMIT $2 OFFSET $3",
            "SELECT count(*) FROM security_incidents WHERE organization_id=$1 AND ($2::text IS NULL OR status=$2)", SecurityIncident,
            (organization_id, limit, offset, selected), (organization_id, selected),
        )

    async def get_incident(self, organization_id: str, incident_id: UUID) -> SecurityIncident | None:
        try:
            async with self._read_connection(organization_id) as conn:
                body = await conn.fetchval("SELECT body::text FROM security_incidents WHERE organization_id=$1 AND incident_id=$2", organization_id, incident_id)
            return await asyncio.to_thread(SecurityIncident.model_validate_json, body) if body is not None else None
        except ValidationError as exc:
            raise DetectionStoreError("Incident contains invalid evidence") from exc
        except DB_ERRORS as exc:
            raise DetectionStoreError("Incident could not be read") from exc

    async def counts(self, organization_id: str) -> tuple[int, int, dict[IncidentStatus, int]]:
        try:
            async with self._read_connection(organization_id) as conn:
                totals = await conn.fetchrow(
                    "SELECT (SELECT count(*) FROM security_events WHERE organization_id=$1) AS events, "
                    "(SELECT count(*) FROM security_detections WHERE organization_id=$1) AS detections", organization_id,
                )
                statuses = await conn.fetch("SELECT status,count(*) AS total FROM security_incidents WHERE organization_id=$1 GROUP BY status", organization_id)
            return int(totals["events"]), int(totals["detections"]), {IncidentStatus(row["status"]): int(row["total"]) for row in statuses}
        except DB_ERRORS as exc:
            raise DetectionStoreError("Detection counts could not be read") from exc

    async def incident_snapshot(self, organization_id: str, incident_id: UUID) -> DetectionSnapshot:
        """Load only this case's supporting rows under a single tenant snapshot."""
        try:
            async with self._read_connection(organization_id) as conn:
                body = await conn.fetchval("SELECT body::text FROM security_incidents WHERE organization_id=$1 AND incident_id=$2", organization_id, incident_id)
                if body is None:
                    return DetectionSnapshot()
                incident = SecurityIncident.model_validate_json(body)
                event_ids = list(incident.event_ids)
                if incident.verification_event_id is not None:
                    event_ids.append(incident.verification_event_id)
                events = await conn.fetch("SELECT body::text AS body FROM security_events WHERE organization_id=$1 AND event_id=ANY($2::uuid[])", organization_id, event_ids)
                detections = await conn.fetch("SELECT body::text AS body FROM security_detections WHERE organization_id=$1 AND detection_id=ANY($2::uuid[])", organization_id, list(incident.detection_ids))
            return await asyncio.to_thread(_snapshot, events, detections, ({"body": body},))
        except ValidationError as exc:
            raise DetectionStoreError("Incident evidence contains invalid state") from exc
        except DB_ERRORS as exc:
            raise DetectionStoreError("Incident evidence could not be read") from exc

    async def replay_records(self, organization_id: str, event_ids: tuple[UUID, ...]) -> dict[UUID, ReplayRecord]:
        if len(event_ids) > 100:
            raise ValueError("Replay lookups are bounded to one event batch")
        if not event_ids:
            return {}
        try:
            async with self._read_connection(organization_id) as conn:
                rows = await conn.fetch("SELECT event_id,collector_id,content_sha256 FROM security_replay_tombstones WHERE organization_id=$1 AND event_id=ANY($2::uuid[])", organization_id, list(event_ids))
            return {row["event_id"]: ReplayRecord(event_id=row["event_id"], collector_id=row["collector_id"], content_sha256=row["content_sha256"]) for row in rows}
        except DB_ERRORS as exc:
            raise DetectionStoreError("Archived replay evidence could not be read") from exc

    async def retention_usage(self, organization_id: str) -> dict[str, int]:
        try:
            async with self._read_connection(organization_id) as conn:
                row = await conn.fetchrow(
                    "SELECT (SELECT COALESCE(sum(payload_bytes),0) FROM security_events WHERE organization_id=$1) + "
                    "(SELECT COALESCE(sum(payload_bytes),0) FROM security_detections WHERE organization_id=$1) + "
                    "(SELECT COALESCE(sum(payload_bytes),0) FROM security_incidents WHERE organization_id=$1) AS bytes, "
                    "(SELECT count(*) FROM security_replay_tombstones WHERE organization_id=$1) AS replay_ids", organization_id,
                )
            return {"retained_bytes": int(row["bytes"]), "replay_ids": int(row["replay_ids"])}
        except DB_ERRORS as exc:
            raise DetectionStoreError("Security storage usage could not be read") from exc

    async def commit(
        self, organization_id: str, events: Sequence[StoredEvent],
        detections: Sequence[Detection], incidents: Sequence[SecurityIncident],
    ) -> None:
        conn = self._owned(organization_id)
        if conn is None:
            raise DetectionStoreError("Detection writes require the tenant transaction lock")
        try:
            # A savepoint keeps this commit atomic even if its caller catches a refusal
            # inside the encompassing tenant transaction.
            async with conn.transaction():
                for event in events:
                    await self._append_event(conn, organization_id, event)
                for detection in detections:
                    await self._append_detection(conn, organization_id, detection)
                for incident in incidents:
                    await self._write_incident(conn, organization_id, incident)
                counts = await conn.fetchrow(
                    "SELECT (SELECT count(*) FROM security_events WHERE organization_id=$1) AS events, "
                    "(SELECT count(*) FROM security_detections WHERE organization_id=$1) AS detections, "
                    "(SELECT count(*) FROM security_incidents WHERE organization_id=$1) AS incidents", organization_id,
                )
                if (
                    int(counts["events"]) > MAX_EVENTS_PER_ORGANIZATION
                    or int(counts["detections"]) > MAX_DETECTIONS_PER_ORGANIZATION
                    or int(counts["incidents"]) > MAX_INCIDENTS_PER_ORGANIZATION
                ):
                    raise DetectionLimitError("Detection retention capacity reached")
                usage = await self.retention_usage(organization_id)
                if usage["retained_bytes"] > MAX_RETAINED_BYTES:
                    raise DetectionLimitError("Security evidence byte capacity reached")
        except DB_ERRORS as exc:
            raise DetectionStoreError("Detection state could not be committed") from exc

    @staticmethod
    async def _append_event(conn: Any, org: str, item: StoredEvent) -> None:
        validated = StoredEvent.model_validate_json(item.model_dump_json())
        inserted = await conn.fetchval(
            "INSERT INTO security_events (organization_id,event_id,asset_id,occurred_at,received_at,content_sha256,collector_id,body) "
            "VALUES ($1,$2,$3,$4,$5,$6,$7,$8::jsonb) ON CONFLICT (organization_id,event_id) DO NOTHING RETURNING 1",
            org, validated.event.event_id, validated.event.asset_id, validated.event.occurred_at,
            validated.received_at, validated.content_sha256, validated.collector_id, validated.model_dump_json(),
        )
        if inserted is None:
            prior = await conn.fetchrow(
                "SELECT content_sha256,collector_id FROM security_events WHERE organization_id=$1 AND event_id=$2",
                org, validated.event.event_id,
            )
            if prior is None or prior["content_sha256"] != validated.content_sha256 or prior["collector_id"] != validated.collector_id:
                raise DetectionConflictError("Telemetry event ID conflicts with stored evidence")

    @staticmethod
    async def _require_event_refs(conn: Any, org: str, asset_id: UUID, event_ids: Sequence[UUID], collector_id: str) -> None:
        distinct = set(event_ids)
        if len(distinct) != len(event_ids):
            raise DetectionConflictError("Evidence references must be unique")
        present = await conn.fetchval(
            "SELECT count(*) FROM security_events WHERE organization_id=$1 AND asset_id=$2 "
            "AND event_id=ANY($3::uuid[]) AND collector_id=$4",
            org, asset_id, list(distinct), collector_id,
        )
        if int(present) != len(distinct):
            raise DetectionConflictError("Evidence references are unavailable for this asset")

    @classmethod
    async def _append_detection(cls, conn: Any, org: str, item: Detection) -> None:
        await cls._require_event_refs(conn, org, item.asset_id, item.event_ids, item.collector_id)
        inserted = await conn.fetchval(
            "INSERT INTO security_detections (organization_id,detection_id,asset_id,observed_at,collector_id,body) "
            "VALUES ($1,$2,$3,$4,$5,$6::jsonb) ON CONFLICT (organization_id,detection_id) DO NOTHING RETURNING 1",
            org, item.detection_id, item.asset_id, item.observed_at, item.collector_id, item.model_dump_json(),
        )
        if inserted is None:
            equal = await conn.fetchval(
                "SELECT body=$3::jsonb FROM security_detections WHERE organization_id=$1 AND detection_id=$2",
                org, item.detection_id, item.model_dump_json(),
            )
            if not equal:
                raise DetectionConflictError("Detection ID conflicts with stored evidence")

    @classmethod
    async def _write_incident(cls, conn: Any, org: str, item: SecurityIncident) -> None:
        await cls._require_event_refs(conn, org, item.asset_id, item.event_ids, item.collector_id)
        if item.verification_event_id is not None:
            await cls._require_event_refs(conn, org, item.asset_id, (item.verification_event_id,), item.collector_id)
        distinct = set(item.detection_ids)
        present = await conn.fetchval(
            "SELECT count(*) FROM security_detections WHERE organization_id=$1 AND asset_id=$2 "
            "AND detection_id=ANY($3::uuid[]) AND collector_id=$4", org, item.asset_id, list(distinct), item.collector_id,
        )
        if len(distinct) != len(item.detection_ids) or int(present) != len(distinct):
            raise DetectionConflictError("Detection references are unavailable for this asset")
        prior = await conn.fetchval(
            "SELECT body::text FROM security_incidents WHERE organization_id=$1 AND incident_id=$2",
            org, item.incident_id,
        )
        if prior is None:
            if item.version != 1:
                raise DetectionConflictError("New incidents must start at version one")
            await conn.execute(
                "INSERT INTO security_incidents (organization_id,incident_id,asset_id,source,status,version,created_at,updated_at,collector_id,body) "
                "VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10::jsonb)", org, item.incident_id, item.asset_id,
                item.source, item.status.value, item.version, item.created_at, item.updated_at, item.collector_id, item.model_dump_json(),
            )
            return
        previous = SecurityIncident.model_validate_json(prior)
        if (
            item.version != previous.version + 1 or item.asset_id != previous.asset_id
            or item.source != previous.source or item.correlation_key != previous.correlation_key
            or item.collector_id != previous.collector_id
            or item.created_at != previous.created_at
            or item.timeline[:len(previous.timeline)] != previous.timeline
        ):
            raise DetectionConflictError("Incident version or immutable history changed; reload before updating")
        updated = await conn.fetchval(
            "UPDATE security_incidents SET status=$3,version=$4,updated_at=$5,body=$6::jsonb "
            "WHERE organization_id=$1 AND incident_id=$2 AND version=$7 RETURNING 1",
            org, item.incident_id, item.status.value, item.version, item.updated_at,
            item.model_dump_json(), previous.version,
        )
        if updated is None:
            raise DetectionConflictError("Incident version changed; reload before updating")

    async def health_check(self) -> None:
        try:
            async with self._pool.acquire() as conn, conn.transaction(readonly=True):
                scope = await conn.fetchval("SELECT current_setting('app.scope',true)")
                unsafe = await conn.fetchval("SELECT rolsuper OR rolbypassrls FROM pg_roles WHERE rolname=current_user")
                rows = await conn.fetch(
                    "SELECT relname,relrowsecurity,relforcerowsecurity,pg_has_role(current_user,c.relowner,'MEMBER') AS owner FROM pg_class c "
                    "JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='public' AND relname=ANY($1::text[])",
                    list(_TABLES),
                )
                if scope != COORDINATOR_SERVER_SETTINGS["app.scope"] or unsafe:
                    raise DetectionStoreError("Detection storage requires an unprivileged scoped connection pool")
                if len(rows) != len(_TABLES) or any(not r["relrowsecurity"] or not r["relforcerowsecurity"] for r in rows):
                    raise DetectionStoreError("Detection schema or forced row-level security is missing")
                if any(r["owner"] for r in rows):
                    raise DetectionStoreError("Detection storage requires a role without schema ownership")
                for table in _TABLES:
                    privileges = ("SELECT", "INSERT", "UPDATE") if table == "security_incidents" else ("SELECT",) if table in ("security_replay_tombstones", "security_retention_receipts") else ("SELECT", "INSERT")
                    for privilege in privileges:
                        if not await conn.fetchval("SELECT has_table_privilege(current_user,$1,$2)", f"public.{table}", privilege):
                            raise DetectionStoreError("Detection storage privileges are incomplete")
                    forbidden = ("INSERT", "UPDATE", "DELETE") if table in ("security_replay_tombstones", "security_retention_receipts") else ("DELETE",) if table == "security_incidents" else ("UPDATE", "DELETE")
                    for privilege in forbidden:
                        if await conn.fetchval("SELECT has_table_privilege(current_user,$1,$2)", f"public.{table}", privilege):
                            raise DetectionStoreError("Detection API role has forbidden evidence maintenance privileges")
        except DB_ERRORS as exc:
            raise DetectionStoreError("Detection storage is unavailable") from exc


def _snapshot(events: Sequence[Any], detections: Sequence[Any], incidents: Sequence[Any]) -> DetectionSnapshot:
    return DetectionSnapshot(
        events=tuple(StoredEvent.model_validate_json(row["body"]) for row in events),
        detections=tuple(Detection.model_validate_json(row["body"]) for row in detections),
        incidents=tuple(SecurityIncident.model_validate_json(row["body"]) for row in incidents),
    )
