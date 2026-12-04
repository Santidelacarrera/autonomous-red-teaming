"""Integrity-bound tenant archives and conservative, deterministic retention plans.

An archive is a recovery artifact, not a digital signature. Only explicitly closed,
old cases may be retired; all observations relevant to retained cases are protected.
"""
from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime, timedelta
from typing import Literal
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from art_sim.detection.models import DetectionSnapshot, IncidentStatus, SecurityIncident
from art_sim.security.identity import ORGANIZATION_ID_PATTERN

MIN_RETENTION_DAYS = 8  # Greater than the seven-day intake window and its clock tolerance.
MAX_SNAPSHOT_BYTES = 64 * 1024 * 1024
MAX_ARCHIVE_BYTES = 2 * MAX_SNAPSHOT_BYTES + 4096


def aware_utc(value: datetime) -> datetime:
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("Archive times require an explicit timezone")
    return value.astimezone(UTC)


def _json(value: object) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)


def _evidence_ids(incident: SecurityIncident) -> set[UUID]:
    return {*incident.event_ids,
            *((incident.verification_event_id,) if incident.verification_event_id else ()),
            *(entry.evidence_event_id for entry in incident.timeline if entry.evidence_event_id is not None)}


def snapshot_digest(snapshot: DetectionSnapshot) -> str:
    content = snapshot.model_dump(mode="json")
    content["events"].sort(key=lambda row: row["event"]["event_id"])
    content["detections"].sort(key=lambda row: row["detection_id"])
    content["incidents"].sort(key=lambda row: row["incident_id"])
    encoded = _json(content).encode("utf-8")
    if len(encoded) > MAX_SNAPSHOT_BYTES:
        raise ValueError("Security snapshot exceeds the archive byte budget")
    return hashlib.sha256(encoded).hexdigest()


def validate_snapshot(snapshot: DetectionSnapshot) -> None:
    """Refuse incomplete or misbound archives before any deletion or restoration."""
    if len(snapshot.events) > 20_000 or len(snapshot.detections) > 5_000 or len(snapshot.incidents) > 5_000:
        raise ValueError("Archive row capacity exceeded")
    events = {row.event.event_id: row for row in snapshot.events}
    detections = {row.detection_id: row for row in snapshot.detections}
    if len(events) != len(snapshot.events) or len(detections) != len(snapshot.detections) or len({row.incident_id for row in snapshot.incidents}) != len(snapshot.incidents):
        raise ValueError("Archive IDs are not unique")
    for detection in snapshot.detections:
        for identifier in detection.event_ids:
            event = events.get(identifier)
            if event is None or event.event.asset_id != detection.asset_id or event.collector_id != detection.collector_id or event.event.source != detection.source:
                raise ValueError("Detection archive evidence is incomplete or misbound")
    for incident in snapshot.incidents:
        for identifier in _evidence_ids(incident):
            event = events.get(identifier)
            if event is None or event.event.asset_id != incident.asset_id or event.collector_id != incident.collector_id or event.event.source != incident.source:
                raise ValueError("Incident archive evidence is incomplete or misbound")
        for identifier in incident.detection_ids:
            referenced = detections.get(identifier)
            if referenced is None or referenced.asset_id != incident.asset_id or referenced.source != incident.source or referenced.collector_id != incident.collector_id or referenced.correlation_key != incident.correlation_key or not set(referenced.event_ids) <= set(incident.event_ids):
                raise ValueError("Incident archive detection references are inconsistent")


class RetentionSelection(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    event_ids: tuple[UUID, ...] = Field(default=(), max_length=20_000)
    detection_ids: tuple[UUID, ...] = Field(default=(), max_length=5_000)
    incident_ids: tuple[UUID, ...] = Field(default=(), max_length=5_000)

    @property
    def counts(self) -> dict[str, int]:
        return {"events": len(self.event_ids), "detections": len(self.detection_ids), "incidents": len(self.incident_ids)}

    @property
    def empty(self) -> bool:
        return not (self.event_ids or self.detection_ids or self.incident_ids)


def retention_selection(snapshot: DetectionSnapshot, cutoff: datetime, now: datetime) -> RetentionSelection:
    cutoff, now = aware_utc(cutoff), aware_utc(now)
    if cutoff > now - timedelta(days=MIN_RETENTION_DAYS):
        raise ValueError("Retention cannot intersect the accepted observation intake window")
    validate_snapshot(snapshot)
    cases = {row.incident_id for row in snapshot.incidents if row.status is IncidentStatus.CLOSED
             and max(row.created_at, row.updated_at, row.last_observed_at, *(entry.at for entry in row.timeline)) < cutoff}
    kept_cases = [row for row in snapshot.incidents if row.incident_id not in cases]
    kept_detection_ids = {identifier for row in kept_cases for identifier in row.detection_ids}
    detections = {row.detection_id for row in snapshot.detections if row.observed_at < cutoff and row.detection_id not in kept_detection_ids}
    kept_event_ids = {identifier for row in kept_cases for identifier in _evidence_ids(row)}
    kept_event_ids.update(identifier for row in snapshot.detections if row.detection_id not in detections for identifier in row.event_ids)
    # Include unreferenced observations of retained cases: cooldown-suppressed negative
    # evidence must continue to invalidate an earlier verification.
    protected = {(row.asset_id, row.source, row.collector_id) for row in kept_cases}
    events = {row.event.event_id for row in snapshot.events if row.event.occurred_at < cutoff and row.received_at < cutoff
              and row.event.event_id not in kept_event_ids and (row.event.asset_id, row.event.source, row.collector_id) not in protected}
    return RetentionSelection(event_ids=tuple(sorted(events, key=str)), detection_ids=tuple(sorted(detections, key=str)), incident_ids=tuple(sorted(cases, key=str)))


class SecurityArchive(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    schema_version: Literal["1.0"] = "1.0"
    organization_id: str = Field(pattern=ORGANIZATION_ID_PATTERN)
    created_at: datetime
    cutoff: datetime
    snapshot_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    snapshot: DetectionSnapshot
    selection: RetentionSelection
    qualification: Literal["Retained collector evidence; integrity is not source authentication or independent security verification."] = "Retained collector evidence; integrity is not source authentication or independent security verification."

    _aware = field_validator("created_at", "cutoff")(aware_utc)

    @field_validator("snapshot", mode="before")
    @classmethod
    def bounded_rows(cls, value: object) -> object:
        if isinstance(value, dict):
            for key, cap in (("events", 20_000), ("detections", 5_000), ("incidents", 5_000)):
                rows = value.get(key, ())
                if isinstance(rows, (tuple, list)) and len(rows) > cap:
                    raise ValueError("Archive row capacity exceeded")
        return value

    @model_validator(mode="after")
    def binds_snapshot_and_selection(self) -> SecurityArchive:
        if snapshot_digest(self.snapshot) != self.snapshot_sha256 or retention_selection(self.snapshot, self.cutoff, self.created_at) != self.selection:
            raise ValueError("Archive digest or retention selection does not match its evidence")
        return self


class ArchiveEnvelope(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    format: Literal["art-security-tenant-v1"] = "art-security-tenant-v1"
    encoding: Literal["utf-8"] = "utf-8"
    sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    content: str = Field(max_length=MAX_SNAPSHOT_BYTES + 1024 * 1024)

    @model_validator(mode="after")
    def binds_content(self) -> ArchiveEnvelope:
        encoded = self.content.encode("utf-8")
        if len(encoded) > MAX_SNAPSHOT_BYTES + 1024 * 1024 or hashlib.sha256(encoded).hexdigest() != self.sha256:
            raise ValueError("Tenant archive digest or byte budget is invalid")
        return self


def build_archive(snapshot: DetectionSnapshot, organization_id: str, cutoff: datetime, now: datetime) -> ArchiveEnvelope:
    archive = SecurityArchive(organization_id=organization_id, created_at=now, cutoff=cutoff,
                              snapshot_sha256=snapshot_digest(snapshot), snapshot=snapshot,
                              selection=retention_selection(snapshot, cutoff, now))
    content = _json(archive.model_dump(mode="json"))
    envelope = ArchiveEnvelope(content=content, sha256=hashlib.sha256(content.encode("utf-8")).hexdigest())
    if len(envelope.model_dump_json().encode("utf-8")) > MAX_ARCHIVE_BYTES:
        raise ValueError("Tenant archive file exceeds its byte budget")
    return envelope


def decode_archive(data: bytes, organization_id: str) -> tuple[ArchiveEnvelope, SecurityArchive]:
    if len(data) > MAX_ARCHIVE_BYTES:
        raise ValueError("Tenant archive file exceeds its byte budget")
    envelope = ArchiveEnvelope.model_validate_json(data)
    archive = SecurityArchive.model_validate_json(envelope.content)
    if archive.organization_id != organization_id:
        raise ValueError("Archive belongs to a different organization")
    return envelope, archive


def restore_snapshot(archive: SecurityArchive) -> DetectionSnapshot:
    """Restore retired rows and their immutable dependencies, never overwrite live cases."""
    selected = archive.selection
    cases = tuple(row for row in archive.snapshot.incidents if row.incident_id in selected.incident_ids)
    detection_ids = {*selected.detection_ids, *(identifier for row in cases for identifier in row.detection_ids)}
    detections = tuple(row for row in archive.snapshot.detections if row.detection_id in detection_ids)
    event_ids = {*selected.event_ids, *(identifier for row in detections for identifier in row.event_ids),
                 *(identifier for row in cases for identifier in _evidence_ids(row))}
    return DetectionSnapshot(incidents=cases, detections=detections,
                             events=tuple(row for row in archive.snapshot.events if row.event.event_id in event_ids))


class RetentionReceipt(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    receipt_id: UUID = Field(default_factory=uuid4)
    action: Literal["prune", "restore"]
    archive_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    before_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    after_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    recorded_at: datetime
    actor: str = Field(min_length=1, max_length=128)
    events: int = Field(strict=True, ge=0, le=20_000)
    detections: int = Field(strict=True, ge=0, le=5_000)
    incidents: int = Field(strict=True, ge=0, le=5_000)

    _aware = field_validator("recorded_at")(aware_utc)
