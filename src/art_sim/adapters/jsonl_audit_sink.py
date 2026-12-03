"""Durable append-only security-audit sink — a real, deployment-owned production adapter.

Writes each typed, already-redacted security event as one JSON line to an append-only file
and fsyncs it, so events survive a crash. This satisfies ``DurableSecurityAuditSink`` and is
intended for durable local capture that a log shipper forwards to a SIEM; the schema is the
same typed ``SecurityAuditEvent`` the API emits, so no credential-shaped data can be stored.

Each line is a hash-chained envelope (``art_sim.security.audit_chain``): a monotonically
increasing ``seq`` plus the hash of the previous line. ``verify_audit_log`` can therefore
prove, from the file alone, that no event was lost, duplicated, altered or reordered.
The sink is the **single writer** of its file: two processes appending to one path would
interleave sequence numbers and the verifier would (correctly) flag the result.

Writes are serialized through an async lock and executed off the event loop.
"""

from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path
from typing import ClassVar

from art_sim.domain.exceptions import DependencyUnavailableError
from art_sim.security.audit import (
    AuditDurability,
    AuditRetentionPolicy,
    SecurityAuditEvent,
)
from art_sim.security.audit_chain import GENESIS_HASH, build_envelope

_BLOCK_BYTES = 65_536
_MAX_SCAN_BYTES = 64 * 1024 * 1024


def _is_json_object(line: str) -> bool:
    """Skip torn fragments left by a crash; the verifier reports them, readers ignore them."""
    try:
        return isinstance(json.loads(line), dict)
    except json.JSONDecodeError:
        return False


def _event_from_line(line: str) -> SecurityAuditEvent:
    """Parse a chained envelope, or a legacy pre-chain line that is the bare event."""
    document = json.loads(line)
    body = document.get("event", document)
    return SecurityAuditEvent.model_validate(body)


class JsonlDurableSecurityAuditSink:
    """Append-only JSONL sink with fsync durability and a bounded recent-tail read."""

    durability: ClassVar[AuditDurability] = AuditDurability.DURABLE

    def __init__(self, path: Path, retention_policy: AuditRetentionPolicy) -> None:
        """Create the sink over a durable append-only file path (parent must exist)."""
        self.retention_policy = retention_policy
        self._path = path
        self._lock = asyncio.Lock()
        self._path.parent.mkdir(parents=True, exist_ok=True)
        self._path.touch(exist_ok=True)
        self._next_seq, self._head_hash, self._needs_newline = self._recover_head()

    def _recover_head(self) -> tuple[int, str, bool]:
        """Resume the chain after a restart from the last intact envelope in the file.

        A crash can leave a torn final fragment. It is never rewritten or deleted (it is
        evidence); the next append starts on a fresh line and the verifier reports the
        fragment as ``malformed`` without reporting a gap.
        """
        # Read backwards in blocks: a multi-GB log must not be loaded into memory at start-up.
        next_seq, head, needs_newline = 1, GENESIS_HASH, False
        with self._path.open("rb") as handle:
            end = handle.seek(0, os.SEEK_END)
            if end:
                handle.seek(end - 1)
                needs_newline = handle.read(1) != b"\n"
            carry = b""
            while end > 0:
                start = max(0, end - _BLOCK_BYTES)
                handle.seek(start)
                parts = (handle.read(end - start) + carry).split(b"\n")
                end = start
                carry = parts[0] if start > 0 else b""  # a block boundary can cut a line: finish it with the next block
                for raw in reversed(parts[1:] if start > 0 else parts):
                    try:
                        document = json.loads(raw)
                    except ValueError:  # torn fragment (or invalid UTF-8): evidence, skipped
                        continue
                    if (
                        isinstance(document, dict)
                        and isinstance(document.get("seq"), int)
                        and isinstance(document.get("hash"), str)
                        and isinstance(document.get("event"), dict)
                    ):
                        return int(document["seq"]) + 1, str(document["hash"]), needs_newline
        return next_seq, head, needs_newline

    async def append(self, event: SecurityAuditEvent) -> None:
        """Append one chained envelope as a JSON line and fsync so it survives a crash."""
        body = event.model_dump(mode="json")
        async with self._lock:
            envelope = build_envelope(self._next_seq, self._head_hash, body)
            line = json.dumps(envelope, separators=(",", ":"), sort_keys=True)
            try:
                await asyncio.to_thread(self._append_sync, line)
            except OSError as error:
                raise DependencyUnavailableError("Audit storage is unavailable") from error
            # Advance the chain only after the line is durable, so a failed write is retried
            # with the same sequence number instead of leaving a gap.
            self._next_seq += 1
            self._head_hash = str(envelope["hash"])

    def _append_sync(self, line: str) -> None:
        with self._path.open("a", encoding="utf-8") as handle:
            if self._needs_newline:
                handle.write("\n")
                self._needs_newline = False
            handle.write(line + "\n")
            handle.flush()
            os.fsync(handle.fileno())

    async def recent(
        self, limit: int = 50, *, organization_id: str | None = None
    ) -> tuple[SecurityAuditEvent, ...]:
        """Return the newest-first events from the durable log, optionally for one tenant only.

        With ``organization_id`` the log is scanned backwards (up to a bounded window) until the tenant's
        newest events are found, so a busy neighbour cannot push a quiet tenant's events out of its view.
        """
        if not 1 <= limit <= 200:
            raise ValueError("Audit limit must be 1..200")
        # No append lock: the file is append-only, so a concurrent writer can at worst leave a
        # torn last line, which ``_is_json_object`` skips. Holding it would block every audit
        # append (and so every request) for the duration of a whole-file scan.
        try:
            raw = await asyncio.to_thread(self._read_tail_sync, limit, organization_id)
        except OSError as error:
            raise DependencyUnavailableError("Audit storage is unavailable") from error
        events = [_event_from_line(entry) for entry in raw]
        if organization_id is not None:
            events = [event for event in events if event.organization_id == organization_id]
        return tuple(reversed(events))

    def _read_tail_sync(self, limit: int, organization_id: str | None = None) -> list[str]:
        """Newest ``limit`` matching lines (oldest first), read backwards in blocks from the end of the file."""
        # Cheap pre-filter on the serialized id (the id pattern cannot contain quotes); the
        # exact comparison happens after parsing in ``recent``.
        marker = f'"organization_id":"{organization_id}"' if organization_id is not None else None
        found: list[str] = []
        with self._path.open("rb") as handle:
            end = handle.seek(0, os.SEEK_END)
            floor = max(0, end - _MAX_SCAN_BYTES)  # shortcut: a tenant quieter than this window sees only the window
            carry = b""
            while end > floor and len(found) < limit:
                start = max(floor, end - _BLOCK_BYTES)
                handle.seek(start)
                parts = (handle.read(end - start) + carry).split(b"\n")
                end = start
                carry = parts[0] if start > 0 else b""  # a block boundary can cut a line: finish it with the next block
                for raw in reversed(parts[1:] if start > 0 else parts):
                    line = raw.decode("utf-8", errors="replace").strip()
                    if line and (marker is None or marker in line) and _is_json_object(line):
                        found.append(line)
                        if len(found) == limit:
                            break
        found.reverse()
        return found

    async def health_check(self) -> None:
        """Verify the durable append path is writable without emitting a synthetic event."""
        try:
            await asyncio.to_thread(self._probe_sync)
        except OSError as error:
            raise DependencyUnavailableError("Audit storage is unavailable") from error

    def _probe_sync(self) -> None:
        # Open for append (creates nothing new) to confirm the descriptor is writable.
        with self._path.open("a", encoding="utf-8"):
            pass

    async def close(self) -> None:
        """No persistent handle is held; nothing to release."""
