"""Bounded telemetry observations, immutable rule evidence, and incident records.

Intake accepts structured facts only. A rule match is not a confirmed compromise,
and a verification observation remains an attestation by its named collector.
Organization scope comes from the authenticated service call, never these payloads.
"""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from hashlib import sha256
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from art_sim.playbooks.models import PlaybookRun


class EventCategory(StrEnum):
    AUTHENTICATION = "authentication"
    CONFIGURATION = "configuration"
    VULNERABILITY = "vulnerability"
    VERIFICATION = "verification"


class EventOutcome(StrEnum):
    SUCCESS = "success"
    FAILURE = "failure"
    UNKNOWN = "unknown"


class DetectionSeverity(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class ConfigurationState(StrEnum):
    INSECURE = "insecure"
    SECURE = "secure"
    UNKNOWN = "unknown"


class SecurityControl(StrEnum):
    PUBLIC_ACCESS = "public_access"
    PRIVILEGED_ACCESS = "privileged_access"
    SECURITY_LOGGING = "security_logging"
    TRANSPORT_SECURITY = "transport_security"


class IncidentStatus(StrEnum):
    OPEN = "open"
    INVESTIGATING = "investigating"
    RESOLVED = "resolved"
    CLOSED = "closed"


def _utc(value: datetime) -> datetime:
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("timestamps must have an explicit timezone")
    return value.astimezone(UTC)


def _safe_text(value: str) -> str:
    if not value.strip() or any(ord(char) < 32 or ord(char) == 127 for char in value):
        raise ValueError("text must be non-empty without control characters")
    return value


class TelemetryEvent(BaseModel):
    """One source observation. Raw logs, credentials, payloads and arbitrary attrs are excluded."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    event_id: UUID
    asset_id: UUID
    occurred_at: datetime
    source: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$")
    category: EventCategory
    outcome: EventOutcome = EventOutcome.UNKNOWN
    severity: DetectionSeverity = DetectionSeverity.MEDIUM
    subject: str | None = Field(default=None, pattern=r"^[A-Za-z0-9][A-Za-z0-9._:@/-]{0,127}$")
    control: SecurityControl | None = None
    configuration_state: ConfigurationState | None = None
    vulnerability_id: UUID | None = None
    evidence_refs: tuple[str, ...] = Field(min_length=1, max_length=8)

    _normalize_time = field_validator("occurred_at")(_utc)

    @field_validator("evidence_refs")
    @classmethod
    def references(cls, values: tuple[str, ...]) -> tuple[str, ...]:
        if any(len(value) > 256 for value in values):
            raise ValueError("evidence references must be at most 256 characters")
        return tuple(_safe_text(value) for value in values)

    @model_validator(mode="after")
    def category_contract(self) -> TelemetryEvent:
        if self.category is EventCategory.CONFIGURATION:
            if self.control is None or self.configuration_state is None:
                raise ValueError("configuration observations require control and state")
        elif self.configuration_state is not None:
            raise ValueError("configuration_state requires category configuration")
        if self.category is EventCategory.VULNERABILITY and self.vulnerability_id is None:
            raise ValueError("vulnerability observations require vulnerability_id")
        if self.category is EventCategory.VULNERABILITY and self.control is not None:
            raise ValueError("vulnerability observations do not carry configuration controls")
        if self.category is EventCategory.CONFIGURATION and self.vulnerability_id is not None:
            raise ValueError("configuration observations do not carry vulnerability IDs")
        if self.category is EventCategory.AUTHENTICATION and (self.control is not None or self.vulnerability_id is not None):
            raise ValueError("authentication observations do not carry configuration or vulnerability fields")
        return self


class EventBatch(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    events: tuple[TelemetryEvent, ...] = Field(min_length=1, max_length=100)

    @model_validator(mode="after")
    def unique_ids(self) -> EventBatch:
        if len({event.event_id for event in self.events}) != len(self.events):
            raise ValueError("event_id must be unique within a batch")
        return self


class StoredEvent(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    event: TelemetryEvent
    collector_id: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9._:@/-]{0,127}$")
    received_at: datetime
    content_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")

    _normalize_time = field_validator("received_at")(_utc)

    @model_validator(mode="after")
    def binds_content(self) -> StoredEvent:
        if self.content_sha256 != sha256(self.event.model_dump_json().encode()).hexdigest():
            raise ValueError("event content does not match its digest")
        return self


class Detection(BaseModel):
    """Immutable evidence for one deterministic versioned rule match, never an exploit verdict."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    detection_id: UUID
    rule_id: str = Field(pattern=r"^[a-z][a-z0-9_.-]{0,127}$")
    correlation_key: str = Field(pattern=r"^[0-9a-f]{64}$")
    asset_id: UUID
    source: str = Field(min_length=1, max_length=128)
    collector_id: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9._:@/-]{0,127}$")
    severity: DetectionSeverity
    title: str = Field(min_length=1, max_length=256)
    observed_at: datetime
    window_start: datetime
    window_end: datetime
    event_ids: tuple[UUID, ...] = Field(min_length=1, max_length=100)
    evidence_basis: str = Field(min_length=1, max_length=512)
    control: SecurityControl | None = None
    vulnerability_id: UUID | None = None

    _normalize_time = field_validator("observed_at", "window_start", "window_end")(_utc)

    @model_validator(mode="after")
    def evidence_window(self) -> Detection:
        if self.window_start > self.window_end or self.observed_at != self.window_end:
            raise ValueError("detection evidence window is inconsistent")
        if len(set(self.event_ids)) != len(self.event_ids):
            raise ValueError("detection evidence IDs must be unique")
        return self


class IncidentTimelineEntry(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    action: str = Field(pattern=r"^[a-z][a-z0-9_]{0,63}$")
    actor: str = Field(min_length=1, max_length=128)
    at: datetime
    reason: str = Field(min_length=10, max_length=512)
    evidence_event_id: UUID | None = None

    _normalize_time = field_validator("at")(_utc)
    _safe_values = field_validator("actor", "reason")(_safe_text)


class SecurityIncident(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    incident_id: UUID
    correlation_key: str = Field(pattern=r"^[0-9a-f]{64}$")
    detection_ids: tuple[UUID, ...] = Field(min_length=1, max_length=100)
    event_ids: tuple[UUID, ...] = Field(min_length=1, max_length=500)
    asset_id: UUID
    source: str = Field(min_length=1, max_length=128)
    collector_id: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9._:@/-]{0,127}$")
    severity: DetectionSeverity
    title: str = Field(min_length=1, max_length=256)
    status: IncidentStatus = IncidentStatus.OPEN
    assignee: str | None = Field(default=None, pattern=r"^[A-Za-z0-9][A-Za-z0-9._:@/-]{0,127}$")
    version: int = Field(strict=True, ge=1)
    created_at: datetime
    updated_at: datetime
    last_observed_at: datetime
    timeline: tuple[IncidentTimelineEntry, ...] = Field(min_length=1, max_length=500)
    verification_event_id: UUID | None = None
    playbook_runs: tuple[PlaybookRun, ...] = Field(default=(), max_length=20)

    _normalize_time = field_validator("created_at", "updated_at", "last_observed_at")(_utc)

    @model_validator(mode="after")
    def incident_evidence(self) -> SecurityIncident:
        if self.status in (IncidentStatus.RESOLVED, IncidentStatus.CLOSED) and self.verification_event_id is None:
            raise ValueError("resolved incidents require verification evidence")
        if len(set(self.event_ids)) != len(self.event_ids) or len(set(self.detection_ids)) != len(self.detection_ids):
            raise ValueError("incident evidence IDs must be unique")
        if self.updated_at < self.created_at:
            raise ValueError("incident update predates its creation")
        return self


class IncidentUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    expected_version: int = Field(strict=True, ge=1)
    status: IncidentStatus | None = None
    assignee: str | None = Field(default=None, pattern=r"^[A-Za-z0-9][A-Za-z0-9._:@/-]{0,127}$")
    reason: str = Field(min_length=10, max_length=512)
    verification_event_id: UUID | None = None

    _safe_reason = field_validator("reason")(_safe_text)

    @field_validator("assignee")
    @classmethod
    def safe_assignee(cls, value: str | None) -> str | None:
        return _safe_text(value) if value is not None else None


class DetectionSnapshot(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    events: tuple[StoredEvent, ...] = ()
    detections: tuple[Detection, ...] = ()
    incidents: tuple[SecurityIncident, ...] = ()


class IngestReceipt(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    accepted: int
    duplicates: int
    detections_created: int
    incidents_created: int
    incident_ids: tuple[UUID, ...]
    source_basis: str = "authorized-source-observations; deterministic rules; no confirmed compromise"


class ReplayRecord(BaseModel):
    """Compact immutable binding retained after an archived event leaves live storage."""
    model_config = ConfigDict(extra="forbid", frozen=True)
    event_id: UUID
    collector_id: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9._:@/-]{0,127}$")
    content_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
