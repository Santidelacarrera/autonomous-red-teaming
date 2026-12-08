"""Offline ECS authentication export normalization with explicit host-to-asset binding."""
from __future__ import annotations

import argparse
import json
import os
import stat
from datetime import datetime
from pathlib import Path
from typing import Never
from uuid import UUID, uuid5

from art_sim.automation.config import _nonfinite, _unique
from art_sim.detection.models import EventBatch, EventCategory, EventOutcome, TelemetryEvent

_NAMESPACE = UUID("72829104-3ed2-4f91-8f26-cc35ad1b879b")


class EcsImportError(Exception):
    pass


def _field(row: dict[str, object], group: str, key: str) -> object:
    nested = row.get(group)
    direct = group + "." + key
    if direct in row and isinstance(nested, dict) and key in nested:
        raise EcsImportError("Ambiguous ECS field")
    return row.get(direct) if direct in row else nested.get(key) if isinstance(nested, dict) else None


def normalize_ecs(raw: bytes) -> EventBatch:
    """Extract attributable facts only; no message, username, password or free-form attrs."""
    try:
        if not raw or len(raw) > 1048576:
            raise ValueError
        document = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique, parse_constant=_nonfinite)
        if not isinstance(document, dict) or set(document) != {"format", "source", "assets", "events"} or document["format"] != "ecs-auth-v1":
            raise ValueError
        source, mapping, rows = document["source"], document["assets"], document["events"]
        if not isinstance(source, str) or not isinstance(mapping, dict) or not 1 <= len(mapping) <= 1000 or not isinstance(rows, list) or not 1 <= len(rows) <= 100:
            raise ValueError
        assets = {key: UUID(value) for key, value in mapping.items() if isinstance(key, str) and isinstance(value, str)}
        if len(assets) != len(mapping):
            raise ValueError
        events = []
        for row in rows:
            if not isinstance(row, dict):
                raise TypeError
            event_id, category = _field(row, "event", "id"), _field(row, "event", "category")
            host, outcome = _field(row, "host", "id"), _field(row, "event", "outcome")
            categories = [category] if isinstance(category, str) else category
            if (not isinstance(event_id, str) or not 1 <= len(event_id) <= 256 or any(ord(c) < 32 for c in event_id)
                or not isinstance(categories, list) or "authentication" not in categories
                or not isinstance(host, str) or host not in assets or _field(row, "event", "kind") not in (None, "event")
                or outcome not in ("success", "failure", "unknown") or not isinstance(row.get("@timestamp"), str)):
                raise ValueError
            canonical = json.dumps([source, event_id], separators=(",", ":"))
            identity = uuid5(_NAMESPACE, canonical)
            events.append(TelemetryEvent(event_id=identity, asset_id=assets[host], occurred_at=datetime.fromisoformat(row["@timestamp"]),
                                         source=source, category=EventCategory.AUTHENTICATION, outcome=EventOutcome(outcome),
                                         evidence_refs=("ecs-event:" + str(identity),)))
        return EventBatch(events=tuple(events))
    except Exception:  # noqa: BLE001 - never reflect raw SIEM data or source parser diagnostics
        raise EcsImportError("ECS export is invalid, unsupported or not explicitly mapped") from None


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> Never:
        self.exit(2, "Invalid ECS import arguments; use --help.\n")


def main(argv: list[str] | None = None) -> int:
    parser = _Parser(description=__doc__)
    parser.add_argument("--input", type=Path)
    parser.add_argument("--emit-events", action="store_true", help="Explicitly output normalized events for private local delivery; contains asset IDs")
    arguments = parser.parse_args(argv)
    if arguments.input is None:
        print(json.dumps({"mode": "plan", "network_checked": False, "events_written": 0, "supported": "ecs-auth-v1"}))
        return 0
    try:
        for path in (arguments.input, *arguments.input.parents):
            info = path.lstat()
            if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
                raise EcsImportError
        with arguments.input.open("rb") as stream:
            if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                raise EcsImportError
            raw = stream.read(1048577)
        batch = normalize_ecs(raw)
    except (OSError, EcsImportError):
        print(json.dumps({"mode": "preview", "status": "failed", "reason": "ecs-input-invalid"}))
        return 2
    if arguments.emit_events:
        print(batch.model_dump_json())
    else:
        print(json.dumps({"mode": "preview", "status": "valid", "events": len(batch.events), "network_checked": False,
                          "qualification": "Explicit mapped source observations; no proof of compromise or server import."}))
    return 0
