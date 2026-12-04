"""Tenant archive integrity, conservative retention and atomic storage boundaries."""

import hashlib
import json
from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

import pytest

from art_sim.detection import archival as archival_module
from art_sim.detection import store as store_module
from art_sim.detection.archival import (
    build_archive,
    decode_archive,
    restore_snapshot,
    retention_selection,
    snapshot_digest,
    validate_snapshot,
)
from art_sim.detection.models import (
    Detection,
    DetectionSeverity,
    DetectionSnapshot,
    EventBatch,
    IncidentStatus,
    IncidentTimelineEntry,
    IncidentUpdate,
    ReplayRecord,
    SecurityControl,
    SecurityIncident,
    StoredEvent,
    TelemetryEvent,
)
from art_sim.detection.service import DetectionService, DetectionValidationError
from art_sim.detection.store import (
    DetectionConflictError,
    DetectionLimitError,
    InMemoryDetectionStore,
    retained_bytes,
)
from art_sim.domain.models import Asset, AssetType, Environment
from art_sim.inventory import InMemoryInventoryStore, InventoryBundle

NOW = datetime(2026, 12, 4, 12, tzinfo=UTC)
CUTOFF = NOW - timedelta(days=10)
OLD = NOW - timedelta(days=20)


def observation(asset_id: UUID, *, at: datetime = OLD, **values: object) -> TelemetryEvent:
    return TelemetryEvent.model_validate({
        "event_id": uuid4(), "asset_id": asset_id, "occurred_at": at,
        "source": "approved-export", "category": "configuration", "control": "public_access",
        "configuration_state": "insecure", "evidence_refs": ["audit:record"], **values,
    })


def stored(event: TelemetryEvent, *, received_at: datetime = OLD) -> StoredEvent:
    return StoredEvent(event=event, collector_id="collector-a", received_at=received_at,
                       content_sha256=hashlib.sha256(event.model_dump_json().encode()).hexdigest())


def case_snapshot(number: int, *, status: IncidentStatus = IncidentStatus.CLOSED,
                  updated_at: datetime = OLD + timedelta(days=1)) -> DetectionSnapshot:
    asset_id = UUID(int=100 + number)
    negative = stored(observation(asset_id, event_id=UUID(int=1000 + number)))
    verification = stored(observation(
        asset_id, event_id=UUID(int=4000 + number), at=OLD + timedelta(hours=1),
        category="verification", configuration_state=None, outcome="success",
    ))
    detection = Detection(
        detection_id=UUID(int=2000 + number), rule_id="configuration.insecure.v1",
        correlation_key=f"{number:064x}", asset_id=asset_id, source="approved-export",
        collector_id="collector-a", severity=DetectionSeverity.HIGH, title="Insecure source observation",
        observed_at=OLD, window_start=OLD, window_end=OLD, event_ids=(negative.event.event_id,),
        evidence_basis="Source-reported insecure configuration, not confirmed compromise.",
        control=SecurityControl.PUBLIC_ACCESS,
    )
    incident = SecurityIncident(
        incident_id=UUID(int=3000 + number), correlation_key=detection.correlation_key,
        detection_ids=(detection.detection_id,), event_ids=(negative.event.event_id,),
        verification_event_id=verification.event.event_id if status in (
            IncidentStatus.CLOSED, IncidentStatus.RESOLVED) else None,
        asset_id=asset_id, source="approved-export", collector_id="collector-a", severity=DetectionSeverity.HIGH,
        title="Investigate source observation", status=status, version=1,
        created_at=OLD, updated_at=updated_at, last_observed_at=OLD,
        timeline=(IncidentTimelineEntry(action="rule_matched", actor="collector-a", at=OLD,
                                        reason="Source reported insecure configuration."),),
    )
    return DetectionSnapshot(events=(negative, verification), detections=(detection,),
                             incidents=(incident,))


def combine(*snapshots: DetectionSnapshot) -> DetectionSnapshot:
    return DetectionSnapshot(
        events=tuple(row for snapshot in snapshots for row in snapshot.events),
        detections=tuple(row for snapshot in snapshots for row in snapshot.detections),
        incidents=tuple(row for snapshot in snapshots for row in snapshot.incidents),
    )


def test_only_old_closed_cases_and_unprotected_evidence_are_selected() -> None:
    closed = case_snapshot(1)
    retained = tuple(case_snapshot(index, status=status) for index, status in (
        (2, IncidentStatus.OPEN), (3, IncidentStatus.INVESTIGATING), (4, IncidentStatus.RESOLVED)))
    recent = case_snapshot(5, updated_at=CUTOFF)
    snapshot = combine(closed, *retained, recent)
    selection = retention_selection(snapshot, CUTOFF, NOW)
    assert selection.incident_ids == (closed.incidents[0].incident_id,)
    assert selection.detection_ids == (closed.detections[0].detection_id,)
    assert set(selection.event_ids) == {row.event.event_id for row in closed.events}
    assert selection.counts == {"events": 2, "detections": 1, "incidents": 1}


def test_cooldown_suppressed_counterevidence_for_a_retained_case_is_protected() -> None:
    active = case_snapshot(1, status=IncidentStatus.OPEN)
    contradictory = stored(observation(active.incidents[0].asset_id,
                                        at=OLD + timedelta(hours=2)))
    unrelated = stored(observation(UUID(int=999)))
    late_received = stored(observation(UUID(int=998)), received_at=CUTOFF)
    recent = stored(observation(UUID(int=997), at=CUTOFF))
    snapshot = active.model_copy(update={
        "events": (*active.events, contradictory, unrelated, late_received, recent),
    })
    selection = retention_selection(snapshot, CUTOFF, NOW)
    assert selection.event_ids == (unrelated.event.event_id,)
    assert not selection.incident_ids and not selection.detection_ids


@pytest.mark.parametrize("recent_field", ["updated_at", "last_observed_at", "timeline"])
def test_closed_cases_with_recent_activity_keep_all_related_evidence(recent_field: str) -> None:
    snapshot = case_snapshot(1)
    values: dict[str, object] = {recent_field: CUTOFF}
    if recent_field == "timeline":
        values = {"timeline": (*snapshot.incidents[0].timeline, IncidentTimelineEntry(
            action="incident_updated", actor="operator-a", at=CUTOFF,
            reason="Recent investigation activity must remain retained.",
        ))}
    incident = snapshot.incidents[0].model_copy(update=values)
    current = snapshot.model_copy(update={"incidents": (incident,)})
    assert retention_selection(current, CUTOFF, NOW).empty


@pytest.mark.parametrize("cutoff,now", [
    (NOW - timedelta(days=7), NOW), (NOW + timedelta(days=1), NOW),
    (CUTOFF.replace(tzinfo=None), NOW), (CUTOFF, NOW.replace(tzinfo=None)),
])
def test_retention_refuses_naive_dates_and_any_intake_window_overlap(
    cutoff: datetime, now: datetime,
) -> None:
    with pytest.raises(ValueError):
        retention_selection(DetectionSnapshot(), cutoff, now)


def test_empty_and_reordered_snapshots_have_deterministic_plans_and_digests() -> None:
    assert retention_selection(DetectionSnapshot(), CUTOFF, NOW).empty
    snapshot = combine(case_snapshot(2), case_snapshot(1))
    reordered = DetectionSnapshot(events=tuple(reversed(snapshot.events)),
                                   detections=tuple(reversed(snapshot.detections)),
                                   incidents=tuple(reversed(snapshot.incidents)))
    assert snapshot_digest(reordered) == snapshot_digest(snapshot)
    assert retention_selection(reordered, CUTOFF, NOW) == retention_selection(snapshot, CUTOFF, NOW)


def test_archive_build_refuses_snapshots_above_the_byte_budget(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(archival_module, "MAX_SNAPSHOT_BYTES", 10)
    with pytest.raises(ValueError, match="snapshot exceeds the archive byte budget"):
        build_archive(case_snapshot(1), "acme", CUTOFF, NOW)


def test_archive_decode_refuses_oversized_files_before_parsing(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(archival_module, "MAX_ARCHIVE_BYTES", 10)
    with pytest.raises(ValueError, match="file exceeds its byte budget"):
        decode_archive(b"this is not valid JSON", "acme")


def test_archive_build_refuses_an_envelope_that_exceeds_its_encoded_file_budget(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(archival_module, "MAX_ARCHIVE_BYTES", 10)
    with pytest.raises(ValueError, match="file exceeds its byte budget"):
        build_archive(case_snapshot(1), "acme", CUTOFF, NOW)


@pytest.mark.parametrize("collection,limit", [
    ("events", 20_000), ("detections", 5_000), ("incidents", 5_000),
])
def test_archive_row_caps_apply_to_already_validated_snapshots(collection: str, limit: int) -> None:
    snapshot = case_snapshot(1)
    values = snapshot.model_dump()
    values[collection] = (getattr(snapshot, collection)[0],) * (limit + 1)
    oversized = DetectionSnapshot.model_validate(values)
    with pytest.raises(ValueError, match="row capacity"):
        validate_snapshot(oversized)


def test_archive_roundtrip_binds_tenant_and_restores_complete_retired_dependencies() -> None:
    retired, live = case_snapshot(1), case_snapshot(2, status=IncidentStatus.OPEN)
    # An old observation received recently stays live, but the retired case's recovery
    # artifact must still include this immutable dependency.
    negative = retired.events[0].model_copy(update={"received_at": NOW})
    retired = retired.model_copy(update={"events": (negative, retired.events[1])})
    snapshot = combine(retired, live)
    envelope = build_archive(snapshot, "acme", CUTOFF, NOW)
    decoded_envelope, archive = decode_archive(envelope.model_dump_json().encode(), "acme")
    assert decoded_envelope == envelope
    assert negative.event.event_id not in archive.selection.event_ids
    restored = restore_snapshot(archive)
    assert restored == retired
    validate_snapshot(restored)
    assert live.incidents[0].incident_id not in {row.incident_id for row in restored.incidents}
    with pytest.raises(ValueError, match="different organization"):
        decode_archive(envelope.model_dump_json().encode(), "other-tenant")


@pytest.mark.parametrize("fault", ["missing", "asset", "source", "collector"])
def test_archive_rejects_missing_or_misbound_timeline_only_references(fault: str) -> None:
    snapshot = case_snapshot(1)
    event = observation(UUID(int=999) if fault == "asset" else snapshot.incidents[0].asset_id,
                        source="another-export" if fault == "source" else "approved-export")
    record = stored(event)
    if fault == "collector":
        record = record.model_copy(update={"collector_id": "collector-b"})
    timeline = IncidentTimelineEntry(action="incident_updated", actor="operator-a", at=OLD,
                                     reason="Reviewed additional source observation.",
                                     evidence_event_id=event.event_id)
    incident = snapshot.incidents[0].model_copy(update={
        "timeline": (*snapshot.incidents[0].timeline, timeline),
    })
    snapshot = snapshot.model_copy(update={
        "events": snapshot.events if fault == "missing" else (*snapshot.events, record),
        "incidents": (incident,),
    })
    with pytest.raises(ValueError, match="incomplete or misbound"):
        build_archive(snapshot, "acme", CUTOFF, NOW)


def test_restore_includes_recently_received_evidence_referenced_only_by_retired_case_timeline() -> None:
    snapshot = case_snapshot(1)
    extra = stored(observation(snapshot.incidents[0].asset_id, at=OLD + timedelta(hours=2),
                               configuration_state="secure"), received_at=NOW)
    timeline = IncidentTimelineEntry(action="incident_updated", actor="operator-a",
                                     at=OLD + timedelta(hours=3),
                                     reason="Reviewed additional source observation.",
                                     evidence_event_id=extra.event.event_id)
    incident = snapshot.incidents[0].model_copy(update={
        "timeline": (*snapshot.incidents[0].timeline, timeline),
    })
    snapshot = snapshot.model_copy(update={"events": (*snapshot.events, extra),
                                           "incidents": (incident,)})
    envelope = build_archive(snapshot, "acme", CUTOFF, NOW)
    _, archive = decode_archive(envelope.model_dump_json().encode(), "acme")
    assert archive.selection.incident_ids == (incident.incident_id,)
    assert extra.event.event_id not in archive.selection.event_ids
    assert extra.event.event_id not in incident.event_ids
    restored = restore_snapshot(archive)
    assert restored == snapshot
    validate_snapshot(restored)


@pytest.mark.parametrize("fault", ["content", "snapshot", "selection", "cutoff", "created_at"])
def test_archive_rejects_tampering_even_when_outer_digest_is_recomputed(fault: str) -> None:
    envelope = build_archive(case_snapshot(1), "acme", CUTOFF, NOW).model_dump(mode="json")
    if fault == "content":
        envelope["content"] += " "
    else:
        content = json.loads(envelope["content"])
        if fault == "snapshot":
            content["snapshot"]["incidents"][0]["title"] = "Altered incident"
        elif fault == "selection":
            content["selection"]["event_ids"] = []
        elif fault == "cutoff":
            content["cutoff"] = NOW.isoformat()
        else:
            content["created_at"] = NOW.replace(tzinfo=None).isoformat()
        envelope["content"] = json.dumps(content)
        envelope["sha256"] = hashlib.sha256(envelope["content"].encode()).hexdigest()
    with pytest.raises(ValueError):
        decode_archive(json.dumps(envelope).encode(), "acme")


@pytest.mark.parametrize("fault", [
    "missing_event", "missing_detection", "missing_verification", "event_asset",
    "event_collector", "event_source", "detection_correlation", "detection_subset",
    "duplicate_event", "duplicate_detection", "duplicate_incident",
])
def test_archive_refuses_incomplete_duplicate_and_misbound_cross_references(fault: str) -> None:
    snapshot = case_snapshot(1)
    events, detections, incidents = snapshot.events, snapshot.detections, snapshot.incidents
    if fault == "missing_event":
        events = events[1:]
    elif fault == "missing_verification":
        events = events[:1]
    elif fault == "missing_detection":
        detections = ()
    elif fault in {"event_asset", "event_collector", "event_source"}:
        values = events[0].event.model_dump()
        values.update({"asset_id": UUID(int=999)} if fault == "event_asset" else
                      {"source": "different-export"} if fault == "event_source" else {})
        first = stored(TelemetryEvent.model_validate(values))
        if fault == "event_collector":
            first = first.model_copy(update={"collector_id": "collector-b"})
        events = (first, events[1])
    elif fault == "detection_correlation":
        detections = (detections[0].model_copy(update={"correlation_key": "f" * 64}),)
    elif fault == "detection_subset":
        detections = (detections[0].model_copy(update={"event_ids": (events[1].event.event_id,)}),)
    elif fault == "duplicate_event":
        events = (*events, events[0])
    elif fault == "duplicate_detection":
        detections = (*detections, detections[0])
    else:
        incidents = (*incidents, incidents[0])
    invalid = DetectionSnapshot(events=events, detections=detections, incidents=incidents)
    with pytest.raises(ValueError):
        build_archive(invalid, "acme", CUTOFF, NOW)


async def replay_lab() -> tuple[DetectionService, InMemoryDetectionStore, TelemetryEvent]:
    store = InMemoryDetectionStore()
    event = observation(uuid4())
    store._replays["acme"][event.event_id] = ReplayRecord(
        event_id=event.event_id, collector_id="collector-a",
        content_sha256=hashlib.sha256(event.model_dump_json().encode()).hexdigest(),
    )
    # Archived duplicates are recognized even after their inventory asset was retired
    # and their occurrence time has left the accepted intake window.
    return DetectionService(store, InMemoryInventoryStore(), clock=lambda: NOW), store, event


async def test_archived_exact_replays_do_not_restore_events_or_create_new_cases() -> None:
    service, store, event = await replay_lab()
    receipts = [await service.ingest("acme", EventBatch(events=(event,)), "collector-a")
                for _ in range(2)]
    assert all((row.accepted, row.duplicates, row.detections_created, row.incidents_created,
                row.incident_ids) == (0, 1, 0, 0, ()) for row in receipts)
    assert await store.snapshot("acme") == DetectionSnapshot()
    assert (await store.retention_usage("acme"))["replay_ids"] == 1
    assert await store.replay_records("foreign", (event.event_id,)) == {}
    with pytest.raises(DetectionValidationError, match="intake window"):
        await service.ingest("foreign", EventBatch(events=(event,)), "collector-a")


@pytest.mark.parametrize("fault", ["collector", "hash"])
async def test_changed_archived_bindings_conflict_without_mutation(fault: str) -> None:
    service, store, event = await replay_lab()
    changed = event.model_copy(update={"evidence_refs": ("audit:changed",)}) if fault == "hash" else event
    with pytest.raises(DetectionConflictError, match="Archived event ID"):
        await service.ingest("acme", EventBatch(events=(changed,)),
                             "collector-b" if fault == "collector" else "collector-a")
    assert await store.snapshot("acme") == DetectionSnapshot()
    assert (await store.retention_usage("acme"))["replay_ids"] == 1
    with pytest.raises(DetectionConflictError, match="governed restore"):
        await store.commit("acme", (stored(event),), (), ())


@pytest.mark.parametrize("operation", ["ingest", "incident_update"])
async def test_retained_byte_budget_refusal_rolls_back_every_staged_row(
    monkeypatch: pytest.MonkeyPatch, operation: str,
) -> None:
    inventory, store = InMemoryInventoryStore(), InMemoryDetectionStore()
    asset = Asset(name="archive-lab", asset_type=AssetType.COMPUTE,
                  environment=Environment.SHADOW, provider="example")
    await inventory.merge("acme", InventoryBundle(assets=(asset,)))
    service = DetectionService(store, inventory, clock=lambda: NOW)
    initial = observation(asset.asset_id, at=NOW - timedelta(minutes=1),
                          evidence_refs=("audit:señal",))
    receipt = await service.ingest("acme", EventBatch(events=(initial,)), "collector-a")
    before = await store.snapshot("acme")
    size = retained_bytes(before.events, before.detections, before.incidents)
    assert size == sum(len(row.model_dump_json().encode("utf-8"))
                       for rows in (before.events, before.detections, before.incidents) for row in rows)
    assert size > sum(len(row.model_dump_json())
                      for rows in (before.events, before.detections, before.incidents) for row in rows)
    monkeypatch.setattr(store_module, "MAX_RETAINED_BYTES", size)
    with pytest.raises(DetectionLimitError, match="byte capacity"):
        if operation == "ingest":
            event = observation(asset.asset_id, at=NOW, control="security_logging")
            await service.ingest("acme", EventBatch(events=(event,)), "collector-a")
        else:
            await service.update_incident("acme", receipt.incident_ids[0], IncidentUpdate(
                expected_version=1, status=IncidentStatus.INVESTIGATING,
                reason="Assigned for investigation by the response team.",
            ), "operator-a")
    assert await store.snapshot("acme") == before
    assert await store.snapshot("foreign") == DetectionSnapshot()
    assert await store.retention_usage("acme") == {"retained_bytes": size, "replay_ids": 0}
    replay = await service.ingest("acme", EventBatch(events=(initial,)), "collector-a")
    assert replay.duplicates == 1 and replay.accepted == replay.incidents_created == 0


async def test_replay_lookup_is_bounded_and_preserves_immutable_bindings() -> None:
    _, store, event = await replay_lab()
    record = (await store.replay_records("acme", (event.event_id,)))[event.event_id]
    with pytest.raises(ValueError, match="bounded"):
        await store.replay_records("acme", tuple(uuid4() for _ in range(101)))
    assert (await store.replay_records("acme", (event.event_id,)))[event.event_id] == record
