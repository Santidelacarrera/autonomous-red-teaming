"""Operator-only archived evidence maintenance using a separate least-privilege role.

The API uses PostgresDetectionStore, never this adapter. Callers hold this instance's
tenant lock and persist/reopen a verified archive before pruning. Database GUCs are
scope guards, not credentials; a dedicated, non-owner role supplies the authority.
"""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import datetime
from typing import Any
from uuid import UUID

from pydantic import ValidationError

from art_sim.adapters.postgres_detection import PostgresDetectionStore
from art_sim.adapters.postgres_store import COORDINATOR_SERVER_SETTINGS, DB_ERRORS
from art_sim.detection.archival import (
    MAX_SNAPSHOT_BYTES,
    ArchiveEnvelope,
    RetentionReceipt,
    SecurityArchive,
    aware_utc,
    decode_archive,
    restore_snapshot,
    snapshot_digest,
    validate_snapshot,
)
from art_sim.detection.models import DetectionSnapshot, ReplayRecord, SecurityIncident, StoredEvent
from art_sim.detection.store import (
    MAX_DETECTIONS_PER_ORGANIZATION,
    MAX_EVENTS_PER_ORGANIZATION,
    MAX_INCIDENTS_PER_ORGANIZATION,
    MAX_REPLAY_RECORDS,
    MAX_RETAINED_BYTES,
    DetectionConflictError,
    DetectionLimitError,
    DetectionStoreError,
)

MAX_RETENTION_RECEIPTS = 10_000
_ACTIVE = ("security_events", "security_detections", "security_incidents")
_LEDGERS = ("security_replay_tombstones", "security_retention_receipts")
_TABLES = (*_ACTIVE, *_LEDGERS)


def _bound_archive(org: str, envelope: ArchiveEnvelope, archive: SecurityArchive, now: datetime) -> datetime:
    try:
        decoded_envelope, decoded_archive = decode_archive(envelope.model_dump_json().encode("utf-8"), org)
        when = aware_utc(now)
        if decoded_envelope != envelope or decoded_archive != archive or when < decoded_archive.created_at:
            raise ValueError("Archive binding or maintenance time changed")
        return when
    except (ValueError, TypeError, ValidationError) as exc:
        raise DetectionConflictError("Maintenance requires a verified archive for this organization and time") from exc


def _receipt_matches(receipt: RetentionReceipt, envelope: ArchiveEnvelope, archive: SecurityArchive) -> bool:
    return (receipt.action == "prune" and receipt.archive_sha256 == envelope.sha256
            and receipt.before_sha256 == archive.snapshot_sha256
            and receipt.events == len(archive.selection.event_ids)
            and receipt.detections == len(archive.selection.detection_ids)
            and receipt.incidents == len(archive.selection.incident_ids))


class PostgresDetectionMaintenanceStore(PostgresDetectionStore):
    """Governed tenant recovery, not an application adapter or full-database DR restore."""

    @staticmethod
    async def _role_health(conn: Any, expected_scope: str) -> str:
        role = await conn.fetchrow(
            "SELECT current_user AS actor,current_setting('app.scope',true) AS scope,"
            "rolsuper,rolbypassrls,rolcreaterole,rolcreatedb,rolreplication,"
            "EXISTS (SELECT 1 FROM pg_auth_members WHERE member=pg_roles.oid) AS memberships,"
            "(EXISTS (SELECT 1 FROM pg_class WHERE relowner=pg_roles.oid) OR "
            "EXISTS (SELECT 1 FROM pg_namespace WHERE nspowner=pg_roles.oid) OR "
            "EXISTS (SELECT 1 FROM pg_database WHERE datdba=pg_roles.oid)) AS ownership "
            "FROM pg_roles WHERE rolname=current_user",
        )
        if role is None or role["scope"] != expected_scope or role["rolsuper"] or role["rolbypassrls"]:
            raise DetectionStoreError("Security maintenance requires a separate unprivileged scoped role")
        if (role["rolcreaterole"] or role["rolcreatedb"] or role["rolreplication"]
            or role["memberships"] or role["ownership"]):
            raise DetectionStoreError("Security maintenance requires a non-owner role without memberships or administrative attributes")
        if await conn.fetchval("SELECT has_schema_privilege(current_user,'public','CREATE')"):
            raise DetectionStoreError("Security maintenance role must not create schema objects")
        tables = await conn.fetch(
            "SELECT relname,relrowsecurity,relforcerowsecurity,pg_has_role(c.relowner,'MEMBER') AS owns "
            "FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace "
            "WHERE n.nspname='public' AND relname=ANY($1::text[])", list(_TABLES),
        )
        if len(tables) != len(_TABLES) or any(not row["relrowsecurity"] or not row["relforcerowsecurity"] or row["owns"] for row in tables):
            raise DetectionStoreError("Security maintenance requires forced tenant RLS and a non-owner role")
        for table in _TABLES:
            required = ("SELECT", "INSERT", "DELETE") if table in _ACTIVE else ("SELECT", "INSERT")
            for privilege in required:
                if not await conn.fetchval("SELECT has_table_privilege(current_user,$1,$2)", f"public.{table}", privilege):
                    raise DetectionStoreError("Security maintenance privileges are incomplete")
            forbidden = ("UPDATE", "TRUNCATE", "TRIGGER", *(("DELETE",) if table in _LEDGERS else ()))
            for privilege in forbidden:
                if await conn.fetchval("SELECT has_table_privilege(current_user,$1,$2)", f"public.{table}", privilege):
                    raise DetectionStoreError("Security maintenance role can alter protected evidence or ledgers")
            if await conn.fetchval("SELECT has_any_column_privilege(current_user,$1,'UPDATE')", f"public.{table}"):
                raise DetectionStoreError("Security maintenance role can alter protected evidence columns")
        if not await conn.fetchval("SELECT has_table_privilege(current_user,'public.inventory_assets','SELECT')"):
            raise DetectionStoreError("Security maintenance requires tenant inventory visibility")
        return str(role["actor"])

    async def health_check(self) -> None:
        try:
            async with self._pool.acquire() as conn, conn.transaction(readonly=True):
                await self._role_health(conn, COORDINATOR_SERVER_SETTINGS["app.scope"])
        except DB_ERRORS as exc:
            raise DetectionStoreError("Security maintenance storage is unavailable") from exc

    @asynccontextmanager
    async def _maintenance(self, org: str) -> AsyncIterator[tuple[Any, str]]:
        conn = self._owned(org)
        if conn is None:
            raise DetectionStoreError("Security maintenance writes require the owned tenant transaction lock")
        try:
            async with conn.transaction():
                await conn.execute("SET LOCAL search_path=pg_catalog,public")
                actor = await self._role_health(conn, "tenant")
                previous = await conn.fetchval("SELECT current_setting('app.security_maintenance',true)")
                await conn.execute("SELECT set_config('app.security_maintenance','archived',true)")
                yield conn, actor
                await conn.execute("SELECT set_config('app.security_maintenance',$1,true)", previous or "")
        except DB_ERRORS as exc:
            raise DetectionStoreError("Security maintenance transaction could not be committed") from exc

    async def _bounded_snapshot(self, org: str, *, allow_over_bytes: bool = False) -> DetectionSnapshot:
        usage = await self.retention_usage(org)
        limit = MAX_SNAPSHOT_BYTES if allow_over_bytes else MAX_RETAINED_BYTES
        if usage["retained_bytes"] > limit or usage["replay_ids"] > MAX_REPLAY_RECORDS:
            raise DetectionLimitError("Security maintenance storage capacity exceeded")
        snapshot = await self.snapshot(org)
        await asyncio.to_thread(validate_snapshot, snapshot)
        return snapshot

    @staticmethod
    async def _receipt_capacity(conn: Any, org: str) -> None:
        total = int(await conn.fetchval("SELECT count(*) FROM security_retention_receipts WHERE organization_id=$1", org))
        if total >= MAX_RETENTION_RECEIPTS:
            raise DetectionLimitError("Security maintenance receipt capacity reached")

    @staticmethod
    async def _read_receipt(conn: Any, org: str, archive_sha256: str, action: str) -> RetentionReceipt | None:
        row = await conn.fetchrow(
            "SELECT receipt_id,action,archive_sha256,recorded_at,body::text AS body "
            "FROM security_retention_receipts WHERE organization_id=$1 AND archive_sha256=$2 AND action=$3 "
            "ORDER BY recorded_at DESC,receipt_id DESC LIMIT 1", org, archive_sha256, action,
        )
        if row is None:
            return None
        try:
            receipt = RetentionReceipt.model_validate_json(row["body"])
            if (receipt.action != action or receipt.archive_sha256 != archive_sha256 or row["receipt_id"] != receipt.receipt_id
                or row["action"] != receipt.action or row["archive_sha256"] != receipt.archive_sha256
                or row["recorded_at"] != receipt.recorded_at):
                raise ValueError("Receipt binding changed")
            return receipt
        except (ValueError, ValidationError) as exc:
            raise DetectionConflictError("The archive maintenance receipt is inconsistent") from exc

    @classmethod
    async def _prune_receipt(cls, conn: Any, org: str, envelope: ArchiveEnvelope, archive: SecurityArchive) -> RetentionReceipt | None:
        receipt = await cls._read_receipt(conn, org, envelope.sha256, "prune")
        if receipt is not None and not _receipt_matches(receipt, envelope, archive):
            raise DetectionConflictError("The archive maintenance receipt does not match its retired selection")
        return receipt

    @staticmethod
    async def _bindings(conn: Any, org: str, events: tuple[StoredEvent, ...]) -> dict[UUID, ReplayRecord]:
        if not events:
            return {}
        rows = await conn.fetch(
            "SELECT event_id,collector_id,content_sha256 FROM security_replay_tombstones "
            "WHERE organization_id=$1 AND event_id=ANY($2::uuid[])", org, [row.event.event_id for row in events],
        )
        bindings = {row["event_id"]: ReplayRecord(event_id=row["event_id"], collector_id=row["collector_id"], content_sha256=row["content_sha256"]) for row in rows}
        for row in events:
            prior = bindings.get(row.event.event_id)
            if prior is not None and (prior.collector_id != row.collector_id or prior.content_sha256 != row.content_sha256):
                raise DetectionConflictError("Archived event ID conflicts with its immutable replay binding")
        return bindings

    @staticmethod
    async def _append_receipt(conn: Any, org: str, receipt: RetentionReceipt) -> None:
        await conn.execute(
            "INSERT INTO security_retention_receipts (organization_id,receipt_id,action,archive_sha256,recorded_at,body) "
            "VALUES ($1,$2,$3,$4,$5,$6::jsonb)", org, receipt.receipt_id, receipt.action,
            receipt.archive_sha256, receipt.recorded_at, receipt.model_dump_json(),
        )

    async def prune(self, org: str, envelope: ArchiveEnvelope, archive: SecurityArchive, now: datetime) -> RetentionReceipt:
        """Retire exactly an archived selection; stale snapshots cause a complete refusal."""
        when = await asyncio.to_thread(_bound_archive, org, envelope, archive, now)
        async with self._maintenance(org) as (conn, actor):
            # Legacy tenants may exceed the newer active byte budget. They can still
            # archive/prune within the separate bounded archive budget to recover capacity.
            before = await self._bounded_snapshot(org, allow_over_bytes=True)
            before_hash = await asyncio.to_thread(snapshot_digest, before)
            selected = archive.selection
            selected_ids = set(selected.event_ids)
            detection_ids, incident_ids = set(selected.detection_ids), set(selected.incident_ids)
            archived_events = tuple(row for row in archive.snapshot.events if row.event.event_id in selected_ids)
            bindings = await self._bindings(conn, org, archived_events)
            prior = await self._prune_receipt(conn, org, envelope, archive)
            if (prior is not None and before_hash == prior.after_sha256
                and not selected_ids.intersection(row.event.event_id for row in before.events)
                and not detection_ids.intersection(row.detection_id for row in before.detections)
                and not incident_ids.intersection(row.incident_id for row in before.incidents)
                and len(bindings) == len(archived_events)):
                return prior
            if before_hash != archive.snapshot_sha256:
                raise DetectionConflictError("Security snapshot changed since this archive was created")
            await self._receipt_capacity(conn, org)
            new_bindings = len(archived_events) - len(bindings)
            usage = await self.retention_usage(org)
            if usage["replay_ids"] + new_bindings > MAX_REPLAY_RECORDS:
                raise DetectionLimitError("Archived replay binding capacity reached")
            for row in archived_events:
                if row.event.event_id not in bindings:
                    await conn.execute(
                        "INSERT INTO security_replay_tombstones (organization_id,event_id,collector_id,content_sha256,archived_at) "
                        "VALUES ($1,$2,$3,$4,$5)", org, row.event.event_id, row.collector_id, row.content_sha256, when,
                    )
            await conn.execute("DELETE FROM security_incidents WHERE organization_id=$1 AND incident_id=ANY($2::uuid[])", org, list(selected.incident_ids))
            await conn.execute("DELETE FROM security_detections WHERE organization_id=$1 AND detection_id=ANY($2::uuid[])", org, list(selected.detection_ids))
            await conn.execute("DELETE FROM security_events WHERE organization_id=$1 AND event_id=ANY($2::uuid[])", org, list(selected.event_ids))
            after = await self._bounded_snapshot(org, allow_over_bytes=True)
            expected = DetectionSnapshot(events=tuple(row for row in before.events if row.event.event_id not in selected_ids),
                                         detections=tuple(row for row in before.detections if row.detection_id not in detection_ids),
                                         incidents=tuple(row for row in before.incidents if row.incident_id not in incident_ids))
            after_hash = await asyncio.to_thread(snapshot_digest, after)
            if after_hash != await asyncio.to_thread(snapshot_digest, expected):
                raise DetectionConflictError("Security retirement did not match the complete archived selection")
            receipt = RetentionReceipt(action="prune", archive_sha256=envelope.sha256, before_sha256=before_hash,
                                       after_sha256=after_hash, recorded_at=when,
                                       actor=actor, events=len(selected.event_ids),
                                       detections=len(selected.detection_ids), incidents=len(selected.incident_ids))
            await self._append_receipt(conn, org, receipt)
            return receipt

    async def restore(self, org: str, envelope: ArchiveEnvelope, archive: SecurityArchive, now: datetime) -> RetentionReceipt:
        """Restore only selected rows/dependencies after a matching local prune; never update live rows."""
        when = await asyncio.to_thread(_bound_archive, org, envelope, archive, now)
        async with self._maintenance(org) as (conn, actor):
            if await self._prune_receipt(conn, org, envelope, archive) is None:
                raise DetectionConflictError("Governed restore requires this database's verified prune receipt")
            before = await self._bounded_snapshot(org)
            desired = await asyncio.to_thread(restore_snapshot, archive)
            await asyncio.to_thread(validate_snapshot, desired)
            bindings = await self._bindings(conn, org, desired.events)
            existing_events = {row.event.event_id: row for row in before.events}
            existing_detections = {row.detection_id: row for row in before.detections}
            existing_cases = {row.incident_id: row for row in before.incidents}
            selected_ids = set(archive.selection.event_ids)
            for event in desired.events:
                prior = existing_events.get(event.event.event_id)
                if (prior is not None and prior != event
                    or (prior is None or event.event.event_id in selected_ids) and event.event.event_id not in bindings):
                    raise DetectionConflictError("Restore event conflicts with live evidence or lacks its replay binding")
            for detection in desired.detections:
                if detection.detection_id in existing_detections and existing_detections[detection.detection_id] != detection:
                    raise DetectionConflictError("Restore detection conflicts with live immutable evidence")
            for incident in desired.incidents:
                if incident.incident_id in existing_cases and existing_cases[incident.incident_id] != incident:
                    raise DetectionConflictError("Restore would overwrite a live or newer incident")
            asset_ids = ({row.event.asset_id for row in desired.events} | {row.asset_id for row in desired.detections}
                         | {row.asset_id for row in desired.incidents})
            assets = int(await conn.fetchval("SELECT count(*) FROM inventory_assets WHERE organization_id=$1 AND asset_id=ANY($2::uuid[])", org, list(asset_ids)))
            if assets != len(asset_ids):
                raise DetectionConflictError("Restore references an asset absent from this organization's inventory")
            new_events = tuple(row for row in desired.events if row.event.event_id not in existing_events)
            new_detections = tuple(row for row in desired.detections if row.detection_id not in existing_detections)
            new_cases = tuple(row for row in desired.incidents if row.incident_id not in existing_cases)
            if (len(before.events) + len(new_events) > MAX_EVENTS_PER_ORGANIZATION
                or len(before.detections) + len(new_detections) > MAX_DETECTIONS_PER_ORGANIZATION
                or len(before.incidents) + len(new_cases) > MAX_INCIDENTS_PER_ORGANIZATION):
                raise DetectionLimitError("Restored evidence exceeds tenant row capacity")
            before_hash = await asyncio.to_thread(snapshot_digest, before)
            if not (new_events or new_detections or new_cases):
                previous = await self._read_receipt(conn, org, envelope.sha256, "restore")
                if previous is not None and previous.after_sha256 == before_hash:
                    return previous
            await self._receipt_capacity(conn, org)
            for event in new_events:
                await self._append_event(conn, org, event)
            for detection in new_detections:
                await self._append_detection(conn, org, detection)
            for incident in new_cases:
                await self._restore_incident(conn, org, incident)
            after = await self._bounded_snapshot(org)
            receipt = RetentionReceipt(action="restore", archive_sha256=envelope.sha256,
                                       before_sha256=before_hash,
                                       after_sha256=await asyncio.to_thread(snapshot_digest, after), recorded_at=when,
                                       actor=actor, events=len(new_events), detections=len(new_detections), incidents=len(new_cases))
            await self._append_receipt(conn, org, receipt)
            return receipt

    @staticmethod
    async def _restore_incident(conn: Any, org: str, item: SecurityIncident) -> None:
        # Archive validation and exact-match checks permit the archived version on INSERT;
        # the application writer intentionally permits only new version-one incidents.
        await conn.execute(
            "INSERT INTO security_incidents (organization_id,incident_id,asset_id,source,status,version,created_at,updated_at,collector_id,body) "
            "VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10::jsonb)", org, item.incident_id, item.asset_id,
            item.source, item.status.value, item.version, item.created_at, item.updated_at, item.collector_id, item.model_dump_json(),
        )
