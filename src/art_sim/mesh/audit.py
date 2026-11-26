"""Per-organization, hash-chained audit trail (reuses the platform's chain primitives).

A trail can start from genesis or *resume* from a verified head (``seq`` and hash of the last stored
envelope), so a mutation only needs the new tail of a long chain, not the whole history.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Sequence
from datetime import datetime

from art_sim.security.audit_chain import GENESIS_HASH, build_envelope, chain_hash

Head = tuple[int, str]  # (seq of the last envelope, its hash)


class AuditUnavailable(Exception):
    """The trail cannot record or a stored chain does not verify; callers must fail closed."""


def verify_envelopes(envelopes: Sequence[dict[str, object]], head: Head | None = None) -> bool:
    """Check seq continuity, ``prev`` linkage and every hash, starting after ``head`` (None = genesis)."""
    seq0, prev = (0, GENESIS_HASH) if head is None else (head[0] + 1, head[1])
    for offset, env in enumerate(envelopes):
        event = env.get("event")
        seq = seq0 + offset
        if not isinstance(event, dict) or env.get("seq") != seq or env.get("prev") != prev:
            return False
        if env.get("hash") != chain_hash(seq, prev, event):
            return False
        prev = str(env["hash"])
    return True


def head_of(envelopes: Sequence[dict[str, object]], head: Head | None = None) -> Head | None:
    return (int(str(envelopes[-1]["seq"])), str(envelopes[-1]["hash"])) if envelopes else head


class MeshAuditTrail:
    """In-memory reference sink. Events carry ids and hashes only, never config values or secrets."""

    def __init__(self) -> None:
        self._base: dict[str, Head | None] = {}
        self._chains: dict[str, list[dict[str, object]]] = defaultdict(list)

    def _head(self, organization_id: str) -> Head | None:
        return head_of(self._chains.get(organization_id, []), self._base.get(organization_id))

    def append(self, organization_id: str, event_type: str, at: datetime, **fields: str) -> None:
        head = self._head(organization_id)
        seq, prev = (0, GENESIS_HASH) if head is None else (head[0] + 1, head[1])
        event = {"type": event_type, "at": at.isoformat(), "org": organization_id, **fields}
        self._chains[organization_id].append(build_envelope(seq, prev, event))

    def events(self, organization_id: str) -> list[dict[str, object]]:
        """Envelopes held locally (the whole chain, or only what was added since ``resume``)."""
        return [dict(e) for e in self._chains.get(organization_id, [])]

    def export(self, organization_id: str) -> list[dict[str, object]]:
        """Envelopes appended since the trail was loaded; these are what must be persisted."""
        return self.events(organization_id)

    def replace(self, organization_id: str, envelopes: list[dict[str, object]]) -> None:
        """Adopt a whole persisted chain, but only if it verifies end to end (otherwise fail closed)."""
        if not verify_envelopes(envelopes):
            raise AuditUnavailable("persisted audit chain failed verification")
        self._base[organization_id] = None
        self._chains[organization_id] = [dict(e) for e in envelopes]

    def resume(self, organization_id: str, head: Head | None) -> None:
        """Continue after an already verified head; nothing before it is held or re-checked here."""
        self._base[organization_id] = head
        self._chains[organization_id] = []

    def verify(self, organization_id: str) -> bool:
        return verify_envelopes(self._chains.get(organization_id, []), self._base.get(organization_id))
