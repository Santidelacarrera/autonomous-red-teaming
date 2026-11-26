"""Per-organization, hash-chained audit trail (reuses the platform's chain primitives)."""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime

from art_sim.security.audit_chain import GENESIS_HASH, build_envelope, chain_hash


class AuditUnavailable(Exception):
    """The trail cannot record; callers must fail closed."""


class MeshAuditTrail:
    """In-memory reference sink. Events carry ids and hashes only, never config values or secrets."""

    def __init__(self) -> None:
        self._chains: dict[str, list[dict[str, object]]] = defaultdict(list)

    def append(self, organization_id: str, event_type: str, at: datetime, **fields: str) -> None:
        chain = self._chains[organization_id]
        prev = str(chain[-1]["hash"]) if chain else GENESIS_HASH
        event = {"type": event_type, "at": at.isoformat(), "org": organization_id, **fields}
        chain.append(build_envelope(len(chain), prev, event))

    def events(self, organization_id: str) -> list[dict[str, object]]:
        """Only this organization's chain is ever reachable."""
        return [dict(e) for e in self._chains.get(organization_id, [])]

    def export(self, organization_id: str) -> list[dict[str, object]]:
        return list(self.events(organization_id))

    def replace(self, organization_id: str, envelopes: list[dict[str, object]]) -> None:
        """Adopt a persisted chain, but only if it verifies end to end (otherwise fail closed)."""
        previous = self._chains.get(organization_id)
        self._chains[organization_id] = [dict(e) for e in envelopes]
        if not self.verify(organization_id):
            if previous is None:
                del self._chains[organization_id]
            else:
                self._chains[organization_id] = previous
            raise AuditUnavailable("persisted audit chain failed verification")

    def verify(self, organization_id: str) -> bool:
        prev = GENESIS_HASH
        for seq, env in enumerate(self._chains.get(organization_id, [])):
            event = env["event"]
            if not isinstance(event, dict) or env["seq"] != seq or env["prev"] != prev:
                return False
            if env["hash"] != chain_hash(seq, prev, event):
                return False
            prev = str(env["hash"])
        return True
