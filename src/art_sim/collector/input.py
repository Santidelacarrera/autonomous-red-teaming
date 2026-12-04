"""Validate a whole file before delivery; preserve caller-assigned immutable event IDs."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator

from art_sim.detection.models import EventBatch, TelemetryEvent

MAX_INPUT_BYTES = 16 * 1024 * 1024
MAX_INPUT_EVENTS = 10_000
MAX_REQUEST_BYTES = 60_000


class CollectorInputError(ValueError):
    """The bounded input cannot be safely delivered; messages never include source values."""


class EventDocument(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    events: tuple[TelemetryEvent, ...] = Field(min_length=1, max_length=MAX_INPUT_EVENTS)

    @model_validator(mode="after")
    def unique_event_ids(self) -> EventDocument:
        if len({event.event_id for event in self.events}) != len(self.events):
            raise ValueError("Event IDs must be unique throughout the document")
        return self


@dataclass(frozen=True)
class PreparedInput:
    source_sha256: str
    manifest_sha256: str
    event_count: int
    batches: tuple[EventBatch, ...]


def _object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise CollectorInputError("Input contains repeated JSON field names")
        result[key] = value
    return result


def _nonfinite(_: str) -> None:
    raise CollectorInputError("Input contains a nonfinite JSON value")


def prepare_input(path: Path) -> PreparedInput:
    """Accept one JSON object with 1..10,000 typed observations, never a raw-log array."""
    try:
        if not path.is_file():
            raise CollectorInputError("Input must be a regular local file")
        with path.open("rb") as stream:
            encoded = stream.read(MAX_INPUT_BYTES + 1)
        if len(encoded) > MAX_INPUT_BYTES:
            raise CollectorInputError("Input exceeds the 16 MiB file budget")
        parsed = json.loads(encoded.decode("utf-8-sig"), object_pairs_hook=_object, parse_constant=_nonfinite)
        document = EventDocument.model_validate(parsed)
    except CollectorInputError:
        raise
    except (OSError, UnicodeError, ValueError, TypeError, RecursionError, ValidationError) as exc:
        raise CollectorInputError("Input is unavailable or does not satisfy the observation schema") from exc
    source = hashlib.sha256(document.model_dump_json().encode("utf-8")).hexdigest()
    batches: list[EventBatch] = []
    pending: list[TelemetryEvent] = []
    pending_bytes = len(b'{"events":[]}')
    for event in document.events:
        size = len(event.model_dump_json().encode("utf-8"))
        if size + len(b'{"events":[]}') > MAX_REQUEST_BYTES:
            raise CollectorInputError("One observation exceeds the request byte budget")
        addition = size + bool(pending)
        if pending and (len(pending) >= 100 or pending_bytes + addition > MAX_REQUEST_BYTES):
            batches.append(EventBatch(events=tuple(pending)))
            pending, pending_bytes = [], len(b'{"events":[]}')
        pending_bytes += size + bool(pending)
        pending.append(event)
    if pending:
        batches.append(EventBatch(events=tuple(pending)))
    manifest = hashlib.sha256(
        json.dumps({"format": "art-collector-batches-v1", "source_sha256": source,
                    "batches": [hashlib.sha256(batch.model_dump_json().encode("utf-8")).hexdigest() for batch in batches]},
                   sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    return PreparedInput(source, manifest, len(document.events), tuple(batches))
