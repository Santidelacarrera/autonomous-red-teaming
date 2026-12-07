"""Defensive observations -> versioned rule evidence -> governed incidents.

This engine has no network clients, shell, offensive actions, LLM calls or external
notifications. The named collector supplies observations; rule matches do not prove
compromise. Resolution records a later collector-attested verification event.
"""

from __future__ import annotations

import hashlib
import json
from collections import defaultdict
from collections.abc import AsyncIterator, Callable, Sequence
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from uuid import NAMESPACE_URL, UUID, uuid5

from art_sim.detection.models import (
    ConfigurationState,
    Detection,
    DetectionSeverity,
    DetectionSnapshot,
    EventBatch,
    EventCategory,
    EventOutcome,
    IncidentStatus,
    IncidentTimelineEntry,
    IncidentUpdate,
    IngestReceipt,
    SecurityIncident,
    StoredEvent,
    TelemetryEvent,
)
from art_sim.detection.store import (
    MAX_DETECTIONS_PER_ORGANIZATION,
    MAX_EVENTS_PER_ORGANIZATION,
    MAX_INCIDENTS_PER_ORGANIZATION,
    MAX_REPLAY_RECORDS,
    MAX_RETAINED_BYTES,
    DetectionConflictError,
    DetectionLimitError,
    DetectionStore,
    DetectionStoreError,
)
from art_sim.domain.models import Criticality
from art_sim.inventory.store import InventoryStore
from art_sim.playbooks.models import PlaybookRun

AUTH_FAILURE_THRESHOLD = 5
CORRELATION_WINDOW = timedelta(minutes=5)
MAX_EVENT_AGE = timedelta(days=7)
MAX_CLOCK_SKEW = timedelta(minutes=5)
RULES_VERSION = "1.0"
RULE_IDS = ("authentication.failures.v1", "configuration.insecure.v1", "vulnerability.critical.v1")
_RULE_CATEGORIES = dict(zip(RULE_IDS, (EventCategory.AUTHENTICATION, EventCategory.CONFIGURATION, EventCategory.VULNERABILITY), strict=True))
_SEVERITY_RANK = {level: index for index, level in enumerate(DetectionSeverity)}


class DetectionValidationError(ValueError):
    """Input observation references unavailable inventory or falls outside allowed time bounds."""


class IncidentNotFoundError(LookupError):
    """No incident exists within the caller's tenant scope."""


class IncidentStateError(ValueError):
    """The requested incident state lacks its required transition or evidence."""


class AssetEvidenceReferenceError(ValueError):
    """An asset has retained telemetry evidence and cannot be silently removed."""


def _event_hash(event: TelemetryEvent) -> str:
    return hashlib.sha256(event.model_dump_json().encode()).hexdigest()


def _key(rule: str, event: TelemetryEvent, collector_id: str) -> str:
    qualifier = (
        event.subject if rule == RULE_IDS[0]
        else event.control.value if rule == RULE_IDS[1] and event.control is not None
        else str(event.vulnerability_id) if rule == RULE_IDS[2] and event.vulnerability_id is not None else ""
    )
    return hashlib.sha256(f"{rule}\x00{collector_id}\x00{event.asset_id}\x00{event.source}\x00{qualifier or ''}".encode()).hexdigest()


class DetectionService:
    """All mutations serialize a tenant's snapshot, evidence validation and commit."""

    def __init__(
        self, store: DetectionStore, inventory: InventoryStore,
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        self._store = store
        self._inventory = inventory
        self._clock = clock

    @property
    def durable(self) -> bool:
        return self._store.durable

    def _now(self) -> datetime:
        now = self._clock()
        if now.tzinfo is None or now.utcoffset() is None:
            raise ValueError("detection clock must be timezone aware")
        return now.astimezone(UTC)

    async def ingest(self, organization_id: str, batch: EventBatch, actor: str) -> IngestReceipt:
        """Atomically ingest known-asset observations and correlate only genuinely new IDs."""
        now = self._now()
        async with self._store.lock(organization_id):
            snapshot = await self._store.snapshot(organization_id)
            held = {record.event.event_id: record for record in snapshot.events}
            archived = await self._store.replay_records(organization_id, tuple(event.event_id for event in batch.events if event.event_id not in held))
            new: list[StoredEvent] = []
            duplicates = 0
            for event in batch.events:
                digest = _event_hash(event)
                existing = held.get(event.event_id)
                previous_archive = archived.get(event.event_id)
                if previous_archive is not None:
                    if previous_archive.content_sha256 != digest or previous_archive.collector_id != actor:
                        raise DetectionConflictError("Archived event ID conflicts with retained replay evidence")
                    duplicates += 1
                    continue
                if existing is not None:
                    if existing.content_sha256 != digest or existing.collector_id != actor:
                        raise DetectionConflictError("Telemetry event ID conflicts with stored evidence")
                    duplicates += 1
                    continue
                if event.occurred_at > now + MAX_CLOCK_SKEW or event.occurred_at < now - MAX_EVENT_AGE:
                    raise DetectionValidationError("Observation timestamp is outside the accepted intake window")
                if event.category is EventCategory.VERIFICATION and event.control is not None and event.vulnerability_id is not None:
                    raise DetectionValidationError("Verification must identify one control or one inventory finding")
                new.append(StoredEvent(event=event, collector_id=actor, received_at=now, content_sha256=digest))
            if not new:
                return IngestReceipt(accepted=0, duplicates=duplicates, detections_created=0, incidents_created=0, incident_ids=())
            referenced = tuple({record.event.asset_id for record in new})
            if await self._inventory.count_existing_assets(organization_id, referenced) != len(referenced):
                raise DetectionValidationError("An observation references an asset outside this organization's inventory")
            critical: set[UUID] = set()
            vulnerability_events = [record.event for record in new if record.event.category is EventCategory.VULNERABILITY]
            if vulnerability_events:
                findings = await self._inventory.get_findings(
                    organization_id, tuple({event.vulnerability_id for event in vulnerability_events if event.vulnerability_id is not None}),
                )
                for event in vulnerability_events:
                    finding = findings.get(event.vulnerability_id) if event.vulnerability_id is not None else None
                    if finding is None or finding.vulnerability.affected_asset_id != event.asset_id:
                        raise DetectionValidationError("Vulnerability observation does not reference this asset's inventory finding")
                    if finding.vulnerability.severity is Criticality.CRITICAL:
                        critical.add(finding.finding_id)
            detections = self._correlate(organization_id, snapshot, new, critical)
            incidents = self._link_incidents(snapshot.incidents, detections, now, actor)
            await self._store.commit(organization_id, new, detections, incidents)
            previous_ids = {incident.incident_id for incident in snapshot.incidents}
            return IngestReceipt(
                accepted=len(new), duplicates=duplicates, detections_created=len(detections),
                incidents_created=sum(incident.incident_id not in previous_ids for incident in incidents),
                incident_ids=tuple(incident.incident_id for incident in incidents),
            )

    def _correlate(
        self, organization_id: str, snapshot: DetectionSnapshot,
        new: Sequence[StoredEvent], critical: set[UUID],
    ) -> tuple[Detection, ...]:
        all_records = (*snapshot.events, *new)
        authentication: dict[str, list[TelemetryEvent]] = defaultdict(list)
        latest_config: dict[str, datetime] = {}
        for record in all_records:
            event = record.event
            if event.category is EventCategory.AUTHENTICATION and event.outcome is EventOutcome.FAILURE:
                authentication[_key(RULE_IDS[0], event, record.collector_id)].append(event)
            if event.category is EventCategory.CONFIGURATION:
                key = _key(RULE_IDS[1], event, record.collector_id)
                existing = latest_config.get(key)
                if existing is None or event.occurred_at > existing:
                    latest_config[key] = event.occurred_at
        for group in authentication.values():
            group.sort(key=lambda event: (event.occurred_at, str(event.event_id)))
        latest_detection: dict[str, datetime] = {}
        for detection in snapshot.detections:
            latest_detection[detection.correlation_key] = max(
                latest_detection.get(detection.correlation_key, detection.observed_at), detection.observed_at,
            )
        verification_times = {record.event.event_id: record.event.occurred_at for record in snapshot.events}
        terminal_verified_at: dict[str, datetime] = {}
        for incident in snapshot.incidents:
            at = verification_times.get(incident.verification_event_id) if incident.verification_event_id else None
            if incident.status in (IncidentStatus.RESOLVED, IncidentStatus.CLOSED) and at is not None:
                terminal_verified_at[incident.correlation_key] = max(
                    terminal_verified_at.get(incident.correlation_key, at), at,
                )
        result: list[Detection] = []
        for record in sorted(new, key=lambda record: (record.event.occurred_at, str(record.event.event_id))):
            event = record.event
            proof: list[TelemetryEvent] = []
            if event.category is EventCategory.AUTHENTICATION and event.outcome is EventOutcome.FAILURE:
                rule, title, severity = RULE_IDS[0], "Repeated authentication failures", DetectionSeverity.MEDIUM
                key = _key(rule, event, record.collector_id)
                verified_at = terminal_verified_at.get(key)
                window = [
                    item for item in authentication[key]
                    if event.occurred_at - CORRELATION_WINDOW <= item.occurred_at <= event.occurred_at
                    and (verified_at is None or item.occurred_at >= verified_at)
                ]
                if len(window) < AUTH_FAILURE_THRESHOLD:
                    continue
                proof = window[-AUTH_FAILURE_THRESHOLD:]
                basis = "Five distinct collector observations of authentication failure within five minutes; this is not proof of compromise."
            elif event.category is EventCategory.CONFIGURATION and event.configuration_state is ConfigurationState.INSECURE:
                rule, title, severity = RULE_IDS[1], "Reported insecure configuration", event.severity
                key = _key(rule, event, record.collector_id)
                if latest_config[key] > event.occurred_at:
                    continue  # only a strictly newer state can supersede this observation
                proof = [event]
                basis = "The authorized collector reported an insecure control state; no independent exploitation or remediation was performed."
            elif event.category is EventCategory.VULNERABILITY and event.vulnerability_id in critical:
                rule, title, severity = RULE_IDS[2], "Critical inventory finding observed", DetectionSeverity.CRITICAL
                key = _key(rule, event, record.collector_id)
                proof = [event]
                basis = "The observation references a critical finding already held in this tenant's inventory; exploitability is not asserted."
            else:
                continue
            previous = latest_detection.get(key)
            verified_at = terminal_verified_at.get(key)
            if verified_at is not None and event.occurred_at < verified_at:
                continue
            if previous is not None and (verified_at is None or previous >= verified_at) and event.occurred_at <= previous + CORRELATION_WINDOW:
                continue  # cooldown also suppresses late arrivals for a previously detected episode
            event_ids = tuple(item.event_id for item in proof)
            detection = Detection(
                detection_id=uuid5(NAMESPACE_URL, f"art-detection:{organization_id}:{rule}:{','.join(map(str, event_ids))}"),
                rule_id=rule, correlation_key=key, asset_id=event.asset_id, source=event.source, collector_id=record.collector_id,
                severity=severity, title=title, observed_at=event.occurred_at,
                window_start=min(item.occurred_at for item in proof), window_end=event.occurred_at,
                event_ids=event_ids, evidence_basis=basis, control=event.control,
                vulnerability_id=event.vulnerability_id,
            )
            result.append(detection)
            latest_detection[key] = event.occurred_at
        return tuple(result)

    @staticmethod
    def _link_incidents(
        existing: Sequence[SecurityIncident], detections: Sequence[Detection], now: datetime, actor: str,
    ) -> tuple[SecurityIncident, ...]:
        original = {incident.incident_id: incident for incident in existing}
        active = {
            incident.correlation_key: incident for incident in sorted(existing, key=lambda incident: incident.updated_at)
            if incident.status in (IncidentStatus.OPEN, IncidentStatus.INVESTIGATING)
        }
        changed: dict[UUID, SecurityIncident] = {}
        for detection in detections:
            prior = active.get(detection.correlation_key)
            entry = IncidentTimelineEntry(
                action="rule_matched", actor=actor, at=now,
                reason=f"Versioned rule {detection.rule_id} matched collector evidence; compromise is not confirmed.",
                evidence_event_id=detection.event_ids[-1],
            )
            if prior is None:
                updated = SecurityIncident(
                    incident_id=uuid5(NAMESPACE_URL, f"art-incident:{detection.detection_id}"),
                    correlation_key=detection.correlation_key, detection_ids=(detection.detection_id,),
                    event_ids=detection.event_ids, asset_id=detection.asset_id, source=detection.source, collector_id=detection.collector_id,
                    severity=detection.severity, title=detection.title, version=1, created_at=now,
                    updated_at=now, last_observed_at=detection.observed_at, timeline=(entry,),
                )
            else:
                base = original.get(prior.incident_id)
                values = prior.model_dump()
                values.update({
                    "detection_ids": (*prior.detection_ids, detection.detection_id),
                    "event_ids": tuple(dict.fromkeys((*prior.event_ids, *detection.event_ids))),
                    "severity": max(prior.severity, detection.severity, key=_SEVERITY_RANK.__getitem__),
                    "updated_at": now, "last_observed_at": max(prior.last_observed_at, detection.observed_at),
                    "timeline": (*prior.timeline, entry), "version": base.version + 1 if base else 1,
                })
                if len(values["detection_ids"]) > 100 or len(values["event_ids"]) > 500 or len(values["timeline"]) > 500:
                    raise DetectionLimitError("Incident evidence capacity reached")
                updated = SecurityIncident.model_validate(values)
            active[detection.correlation_key] = updated
            changed[updated.incident_id] = updated
        return tuple(changed.values())

    async def list_events(self, organization_id: str, limit: int = 50, offset: int = 0) -> tuple[list[StoredEvent], int]:
        self._page(limit, offset)
        return await self._store.events_page(organization_id, limit, offset)

    async def list_detections(self, organization_id: str, limit: int = 50, offset: int = 0) -> tuple[list[Detection], int]:
        self._page(limit, offset)
        return await self._store.detections_page(organization_id, limit, offset)

    async def list_incidents(
        self, organization_id: str, limit: int = 50, offset: int = 0, status: IncidentStatus | None = None,
    ) -> tuple[list[SecurityIncident], int]:
        self._page(limit, offset)
        return await self._store.incidents_page(organization_id, limit, offset, status)

    @staticmethod
    def _page(limit: int, offset: int) -> None:
        if type(limit) is not int or type(offset) is not int or not 1 <= limit <= 200 or offset < 0:
            raise ValueError("pagination requires integer limit 1..200 and nonnegative offset")

    async def get_incident(self, organization_id: str, incident_id: UUID) -> SecurityIncident:
        incident = await self._store.get_incident(organization_id, incident_id)
        if incident is None:
            raise IncidentNotFoundError("Incident does not exist in this organization")
        return incident

    async def evidence(self, organization_id: str, incident_id: UUID) -> tuple[list[StoredEvent], list[Detection]]:
        snapshot = await self._store.incident_snapshot(organization_id, incident_id)
        incident = self._incident(snapshot, incident_id)
        ids = set(incident.event_ids)
        if incident.verification_event_id is not None:
            ids.add(incident.verification_event_id)
        return (
            sorted((row for row in snapshot.events if row.event.event_id in ids), key=lambda row: row.event.occurred_at),
            [row for row in snapshot.detections if row.detection_id in incident.detection_ids],
        )

    async def export_incident(self, organization_id: str, incident_id: UUID) -> dict[str, str]:
        """Export one consistent case and its complete retained supporting evidence.

        Hash the exact UTF-8 content string, avoiding cross-language float/JSON
        canonicalization differences. A digest is integrity evidence, not a signature.
        """
        snapshot = await self._store.incident_snapshot(organization_id, incident_id)
        incident = self._incident(snapshot, incident_id)
        required_events = set(incident.event_ids)
        if incident.verification_event_id is not None:
            required_events.add(incident.verification_event_id)
        if required_events != {row.event.event_id for row in snapshot.events} or set(incident.detection_ids) != {row.detection_id for row in snapshot.detections}:
            raise DetectionStoreError("The incident export is missing referenced evidence")
        if any(not set(row.event_ids) <= required_events for row in snapshot.detections):
            raise DetectionStoreError("Detection evidence is inconsistent with the incident")
        if (
            any(row.event.asset_id != incident.asset_id or row.event.source != incident.source or row.collector_id != incident.collector_id for row in snapshot.events)
            or any(row.asset_id != incident.asset_id or row.source != incident.source or row.collector_id != incident.collector_id or row.correlation_key != incident.correlation_key for row in snapshot.detections)
        ):
            raise DetectionStoreError("Incident export evidence bindings are inconsistent")
        content = json.dumps({
            "schema_version": "1.0", "organization_id": organization_id, "generated_at": self._now().isoformat(),
            "qualification": "Collector-attested observations and deterministic rules; no proof of compromise or independent production remediation.",
            "incident": incident.model_dump(mode="json"),
            "events": [row.model_dump(mode="json") for row in sorted(snapshot.events, key=lambda row: str(row.event.event_id))],
            "detections": [row.model_dump(mode="json") for row in sorted(snapshot.detections, key=lambda row: str(row.detection_id))],
        }, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
        encoded = content.encode("utf-8")
        if len(encoded) > 8 * 1024 * 1024:
            raise DetectionLimitError("Incident export exceeds its byte budget")
        return {"format": "art-security-incident-v1", "encoding": "utf-8", "sha256": hashlib.sha256(encoded).hexdigest(), "content": content}

    async def verification_candidates(self, organization_id: str, incident_id: UUID) -> list[StoredEvent]:
        """At most 20 recent, fully bound verification observations for operator review."""
        snapshot = await self._store.snapshot(organization_id)
        incident = self._incident(snapshot, incident_id)
        related = self._verification_detections(snapshot, incident)
        after = incident.last_observed_at
        now = self._now()
        if incident.status is IncidentStatus.RESOLVED:
            previous = next((row for row in snapshot.events if row.event.event_id == incident.verification_event_id), None)
            if previous is None:
                raise DetectionStoreError("The resolved incident is missing its verification evidence")
            after = max(after, previous.event.occurred_at)
        candidates = sorted((row for row in snapshot.events if
            row.event.category is EventCategory.VERIFICATION
            and row.event.outcome is EventOutcome.SUCCESS
            and not (row.event.control is not None and row.event.vulnerability_id is not None)
            and row.event.asset_id == incident.asset_id and row.collector_id == incident.collector_id
            and row.event.source == incident.source and after < row.event.occurred_at <= now
            and any(_key(item.rule_id, row.event, row.collector_id) == incident.correlation_key for item in related)
        ), key=lambda row: row.event.occurred_at, reverse=True)[:20]
        qualified = []
        for row in candidates:
            try:
                self._verification(snapshot, incident, row.event.event_id)
            except IncidentStateError:
                continue
            qualified.append(row)
        return qualified

    @staticmethod
    def _incident(snapshot: DetectionSnapshot, incident_id: UUID) -> SecurityIncident:
        incident = next((item for item in snapshot.incidents if item.incident_id == incident_id), None)
        if incident is None:
            raise IncidentNotFoundError("Incident does not exist in this organization")
        return incident

    async def update_incident(
        self, organization_id: str, incident_id: UUID, change: IncidentUpdate, actor: str,
    ) -> SecurityIncident:
        async with self._store.lock(organization_id):
            snapshot = await self._store.snapshot(organization_id)
            incident = self._incident(snapshot, incident_id)
            if incident.version != change.expected_version:
                raise DetectionConflictError("Incident version changed; reload before updating")
            status = change.status or incident.status
            transitions = {
                IncidentStatus.OPEN: {IncidentStatus.OPEN, IncidentStatus.INVESTIGATING, IncidentStatus.RESOLVED},
                IncidentStatus.INVESTIGATING: {IncidentStatus.INVESTIGATING, IncidentStatus.RESOLVED},
                IncidentStatus.RESOLVED: {IncidentStatus.RESOLVED, IncidentStatus.CLOSED},
                IncidentStatus.CLOSED: set(),
            }
            if status not in transitions[incident.status]:
                raise IncidentStateError("Incident state does not permit this transition")
            verification_id = incident.verification_event_id
            event_ids = incident.event_ids
            if status is IncidentStatus.RESOLVED:
                verification_id = self._verification(snapshot, incident, change.verification_event_id)
                if incident.status is IncidentStatus.RESOLVED:
                    previous = next((row for row in snapshot.events if row.event.event_id == incident.verification_event_id), None)
                    replacement = next(row for row in snapshot.events if row.event.event_id == verification_id)
                    if previous is None:
                        raise DetectionStoreError("The resolved incident is missing its verification evidence")
                    if replacement.event.occurred_at <= previous.event.occurred_at:
                        raise IncidentStateError("Renewing resolution requires distinct, strictly later verification evidence")
                    if previous.event.event_id not in event_ids:
                        if len(event_ids) >= 500:
                            raise DetectionLimitError("Incident evidence capacity reached")
                        # The previous proof remains attributable in the timeline,
                        # incident reads, exports and retention after replacement.
                        event_ids = (*event_ids, previous.event.event_id)
            elif change.verification_event_id is not None:
                raise IncidentStateError("Verification evidence is only accepted when resolving an incident")
            elif status is IncidentStatus.CLOSED:
                # New evidence can arrive after resolution. Recheck under the same
                # tenant lock as the closing write instead of trusting an old UUID.
                verification_id = self._verification(snapshot, incident, verification_id)
            now = self._now()
            entry = IncidentTimelineEntry(
                action="source_verified" if status is IncidentStatus.RESOLVED else "incident_updated",
                actor=actor, at=now, reason=change.reason, evidence_event_id=verification_id,
            )
            if len(incident.timeline) >= 500:
                raise DetectionLimitError("Incident timeline capacity reached")
            values = incident.model_dump()
            values.update({
                "status": status, "assignee": change.assignee if "assignee" in change.model_fields_set else incident.assignee,
                "verification_event_id": verification_id, "event_ids": event_ids, "version": incident.version + 1,
                "updated_at": now, "timeline": (*incident.timeline, entry),
            })
            updated = SecurityIncident.model_validate(values)
            await self._store.commit(organization_id, (), (), (updated,))
            return updated

    def _verification(self, snapshot: DetectionSnapshot, incident: SecurityIncident, event_id: UUID | None) -> UUID:
        record = next((item for item in snapshot.events if item.event.event_id == event_id), None)
        if record is None:
            raise IncidentStateError("Resolution requires a stored verification observation")
        event = record.event
        related = self._verification_detections(snapshot, incident)
        auth_rule = any(item.rule_id == RULE_IDS[0] for item in related)
        auth_subjects = {
            item.event.subject for item in snapshot.events
            if item.event.event_id in incident.event_ids and item.event.category is EventCategory.AUTHENTICATION
        }
        if (
            event.category is not EventCategory.VERIFICATION or event.outcome is not EventOutcome.SUCCESS
            or event.control is not None and event.vulnerability_id is not None
            or event.asset_id != incident.asset_id or event.source != incident.source
            or record.collector_id != incident.collector_id
            or event.occurred_at <= incident.last_observed_at or event.occurred_at > self._now()
            or any(item.control is not None and item.control != event.control for item in related)
            or any(item.vulnerability_id is not None and item.vulnerability_id != event.vulnerability_id for item in related)
            or auth_rule and (
                len(auth_subjects) != 1 or event.subject not in auth_subjects
                or event.control is not None or event.vulnerability_id is not None
            )
        ):
            raise IncidentStateError("Verification must be a later successful observation of the same asset, collector and control")
        # Cooldown suppresses duplicate detections, not contradictory evidence. A later
        # negative observation must invalidate an older verification even if no new rule
        # detection was emitted. Equal timestamps cannot establish a safe ordering.
        for row in snapshot.events:
            observed = row.event
            if row.collector_id != incident.collector_id or observed.occurred_at < event.occurred_at:
                continue
            negative = (
                observed.category is EventCategory.CONFIGURATION and observed.configuration_state is ConfigurationState.INSECURE
                or observed.category is EventCategory.AUTHENTICATION and observed.outcome is EventOutcome.FAILURE
                or observed.category is EventCategory.VULNERABILITY
                or observed.category is EventCategory.VERIFICATION and observed.outcome is EventOutcome.FAILURE
            )
            if negative and any(
                observed.category in (_RULE_CATEGORIES.get(item.rule_id), EventCategory.VERIFICATION)
                and (item.rule_id != RULE_IDS[0] or observed.control is None and observed.vulnerability_id is None)
                and _key(item.rule_id, observed, row.collector_id) == incident.correlation_key
                for item in related
            ):
                raise IncidentStateError("A later contradictory observation requires newer verification evidence")
        return event.event_id

    @staticmethod
    def _verification_detections(snapshot: DetectionSnapshot, incident: SecurityIncident) -> list[Detection]:
        """Missing or inconsistent rule context cannot authorize a lifecycle decision."""
        identifiers = set(incident.detection_ids)
        related = [row for row in snapshot.detections if row.detection_id in identifiers]
        events = {row.event.event_id: row for row in snapshot.events}
        if identifiers != {row.detection_id for row in related} or any(
            row.rule_id not in _RULE_CATEGORIES or row.asset_id != incident.asset_id
            or row.source != incident.source or row.collector_id != incident.collector_id
            or row.correlation_key != incident.correlation_key
            or not set(row.event_ids) <= set(incident.event_ids)
            or any(identifier not in events for identifier in row.event_ids)
            or any(
                events[identifier].event.asset_id != incident.asset_id
                or events[identifier].event.source != incident.source
                or events[identifier].collector_id != incident.collector_id
                for identifier in row.event_ids if identifier in events
            )
            for row in related
        ):
            raise DetectionStoreError("Incident verification context is incomplete or inconsistent")
        return related

    async def append_playbook(
        self, organization_id: str, incident_id: UUID, expected_version: int, run: PlaybookRun, actor: str,
    ) -> SecurityIncident:
        async with self._store.lock(organization_id):
            snapshot = await self._store.snapshot(organization_id)
            incident = self._incident(snapshot, incident_id)
            if incident.version != expected_version or run.incident_version != expected_version:
                raise DetectionConflictError("Incident version changed while the response plan was generated")
            if run.trigger_incident_id != incident.incident_id:
                raise IncidentStateError("Playbook result belongs to another incident")
            if incident.status not in (IncidentStatus.OPEN, IncidentStatus.INVESTIGATING):
                raise IncidentStateError("Only active incidents accept investigation playbooks")
            if len(incident.playbook_runs) >= 20 or len(incident.timeline) >= 500:
                raise DetectionLimitError("Incident response-plan capacity reached")
            now = self._now()
            values = incident.model_dump()
            values.update({
                "version": incident.version + 1, "updated_at": now,
                "playbook_runs": (*incident.playbook_runs, run),
                "timeline": (*incident.timeline, IncidentTimelineEntry(
                    action="playbook_generated", actor=actor, at=now,
                    reason="A governed investigation plan was generated; no infrastructure action was executed.",
                )),
            })
            updated = SecurityIncident.model_validate(values)
            await self._store.commit(organization_id, (), (), (updated,))
            return updated

    @asynccontextmanager
    async def guard_asset_delete(self, organization_id: str, asset_id: UUID) -> AsyncIterator[None]:
        async with self._store.lock(organization_id):
            snapshot = await self._store.snapshot(organization_id)
            if (
                any(record.event.asset_id == asset_id for record in snapshot.events)
                or any(detection.asset_id == asset_id for detection in snapshot.detections)
                or any(incident.asset_id == asset_id for incident in snapshot.incidents)
            ):
                raise AssetEvidenceReferenceError("Asset is referenced by retained security evidence")
            yield

    async def summary(self, organization_id: str) -> dict[str, object]:
        events, detections, counts = await self._store.counts(organization_id)
        retention = await self._store.retention_usage(organization_id)
        return {
            "data_source": "tenant-security-observations", "durable": self.durable,
            "events": events, "detections": detections, "incidents": sum(counts.values()),
            "incident_status_counts": {status.value: counts.get(status, 0) for status in IncidentStatus},
            "active_incidents": sum(counts.get(status, 0) for status in (IncidentStatus.OPEN, IncidentStatus.INVESTIGATING)),
            "storage": {**retention, "retained_byte_limit": MAX_RETAINED_BYTES, "replay_id_limit": MAX_REPLAY_RECORDS},
            "rules_version": RULES_VERSION, "rule_ids": list(RULE_IDS),
            "retention_capacity": {
                "events": MAX_EVENTS_PER_ORGANIZATION, "detections": MAX_DETECTIONS_PER_ORGANIZATION,
                "incidents": MAX_INCIDENTS_PER_ORGANIZATION,
            },
            "evidence_basis": "Collector observations and deterministic rule matches; no confirmed compromise or autonomous execution.",
        }
