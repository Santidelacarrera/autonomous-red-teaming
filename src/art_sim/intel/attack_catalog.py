"""Versioned MITRE ATT&CK catalog: parse the official STIX bundle, keep a compact verified copy.

The upstream bundle (tens of MB) is parsed once by the scheduled fetch job. What the API reads is a
compact normalized file that records the catalog version, the SHA-256 of the exact upstream bytes it
was built from, and when it was built, so every technique shown to a user is traceable to a named
release of an official source. Nothing is inferred: a technique id that is not in the loaded catalog
is reported as unknown, never completed from memory.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import threading
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, ValidationError

MAX_BUNDLE_BYTES = 128 * 1024 * 1024
MAX_NORMALIZED_BYTES = 16 * 1024 * 1024
MIN_TECHNIQUES = 100  # the real Enterprise catalog has several hundred; far fewer means a bad download
NORMALIZED_FILENAME = "attack-catalog.json"
TECHNIQUE_ID = re.compile(r"^T\d{4}(\.\d{3})?$")
DESCRIPTION_LIMIT = 500


class AttackCatalogError(ValueError):
    """The bundle or the normalized file is malformed; nothing is published or loaded."""


class AttackTechnique(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    technique_id: str = Field(pattern=r"^T\d{4}(\.\d{3})?$")
    name: str = Field(min_length=1, max_length=200)
    tactics: tuple[str, ...]
    platforms: tuple[str, ...]
    description: str = Field(max_length=DESCRIPTION_LIMIT + 3)
    url: str = Field(pattern=r"^https://attack\.mitre\.org/techniques/T\d{4}(/\d{3})?$")
    is_subtechnique: bool
    deprecated: bool


class AttackCatalog(BaseModel):
    """A named release of the catalog plus the provenance needed to verify it."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    domain: str
    version: str = Field(min_length=1, max_length=32)
    source_url: str
    source_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    built_at: datetime
    techniques: tuple[AttackTechnique, ...] = Field(min_length=1)

    def get(self, technique_id: str) -> AttackTechnique | None:
        return next((t for t in self.techniques if t.technique_id == technique_id), None)


def _external(obj: dict[str, Any]) -> tuple[str, str] | None:
    for ref in obj.get("external_references", ()):
        if isinstance(ref, dict) and ref.get("source_name") == "mitre-attack":
            external_id, url = ref.get("external_id"), ref.get("url")
            if isinstance(external_id, str) and isinstance(url, str):
                return external_id, url
    return None


def parse_attack_stix(
    raw: bytes, *, source_url: str, domain: str = "enterprise-attack", min_techniques: int = MIN_TECHNIQUES,
    now: datetime | None = None,
) -> AttackCatalog:
    """Validate a STIX 2.1 bundle and extract active techniques (revoked ones are dropped)."""
    if len(raw) > MAX_BUNDLE_BYTES:
        raise AttackCatalogError("bundle exceeds the size bound")
    try:
        bundle = json.loads(raw)
    except (ValueError, RecursionError) as exc:
        raise AttackCatalogError("bundle is not valid JSON") from exc
    objects = bundle.get("objects") if isinstance(bundle, dict) else None
    if not isinstance(bundle, dict) or bundle.get("type") != "bundle" or not isinstance(objects, list):
        raise AttackCatalogError("not a STIX bundle")
    versions = {o.get("x_mitre_version") for o in objects if isinstance(o, dict) and o.get("type") == "x-mitre-collection"}
    versions.discard(None)
    if len(versions) != 1 or not isinstance(next(iter(versions)), str):
        raise AttackCatalogError("bundle must carry exactly one collection version")
    version = str(next(iter(versions)))
    found: dict[str, AttackTechnique] = {}
    for obj in objects:
        if not isinstance(obj, dict) or obj.get("type") != "attack-pattern" or obj.get("revoked") is True:
            continue
        ref = _external(obj)
        if ref is None or not TECHNIQUE_ID.match(ref[0]):
            continue
        description = str(obj.get("description", "")).strip().replace("\n", " ")
        tactics = tuple(
            phase["phase_name"] for phase in obj.get("kill_chain_phases", ())
            if isinstance(phase, dict) and phase.get("kill_chain_name") == "mitre-attack" and isinstance(phase.get("phase_name"), str)
        )
        try:
            found[ref[0]] = AttackTechnique(
                technique_id=ref[0],
                name=str(obj.get("name", "")),
                tactics=tactics,
                platforms=tuple(p for p in obj.get("x_mitre_platforms", ()) if isinstance(p, str)),
                description=description if len(description) <= DESCRIPTION_LIMIT else description[:DESCRIPTION_LIMIT] + "...",
                url=ref[1],
                is_subtechnique=obj.get("x_mitre_is_subtechnique") is True,
                deprecated=obj.get("x_mitre_deprecated") is True,
            )
        except ValidationError as exc:
            raise AttackCatalogError(f"technique {ref[0]} is malformed") from exc
    if len(found) < min_techniques:
        raise AttackCatalogError(f"only {len(found)} techniques found; refusing a suspiciously small catalog")
    return AttackCatalog(
        domain=domain,
        version=version,
        source_url=source_url,
        source_sha256=hashlib.sha256(raw).hexdigest(),
        built_at=now or datetime.now(UTC),
        techniques=tuple(sorted(found.values(), key=lambda t: t.technique_id)),
    )


def load_normalized(path: Path) -> AttackCatalog:
    """Read the compact file the fetch job published; strict, bounded."""
    with path.open("rb") as handle:
        raw = handle.read(MAX_NORMALIZED_BYTES + 1)
    if len(raw) > MAX_NORMALIZED_BYTES:
        raise AttackCatalogError("normalized catalog exceeds the size bound")
    try:
        return AttackCatalog.model_validate_json(raw)
    except ValidationError as exc:
        raise AttackCatalogError("normalized catalog failed validation") from exc


def attack_source_from_environment() -> FileAttackSource:
    """The catalog left in ``ART_INTEL_DIR`` by ``scripts/fetch_attack_catalog.py``."""
    return FileAttackSource(Path(os.getenv("ART_INTEL_DIR", "/app/var/intel")))


@dataclass(frozen=True, slots=True)
class AttackStatus:
    available: bool
    version: str | None = None
    techniques: int = 0
    source_url: str | None = None
    source_sha256: str | None = None
    built_at: str | None = None
    age_days: int | None = None
    error: str | None = None


class FileAttackSource:
    """Serve the published catalog from disk; reload when the file changes, keep the last good copy."""

    def __init__(self, directory: Path) -> None:
        self._path = directory / NORMALIZED_FILENAME
        self._lock = threading.Lock()
        self._mtime: float | None = None
        self._catalog: AttackCatalog | None = None
        self._error: str | None = None

    def catalog(self) -> AttackCatalog | None:
        with self._lock:
            try:
                mtime = self._path.stat().st_mtime
            except OSError:
                self._error = None if self._catalog is None else "catalog file disappeared; serving the last loaded copy"
                return self._catalog
            if mtime != self._mtime:
                try:
                    self._catalog, self._error = load_normalized(self._path), None
                except (AttackCatalogError, OSError) as exc:
                    self._error = f"catalog rejected: {type(exc).__name__}"
                self._mtime = mtime
            return self._catalog

    def status(self, now: datetime | None = None) -> AttackStatus:
        catalog = self.catalog()
        if catalog is None:
            return AttackStatus(available=False, error=self._error)
        age = ((now or datetime.now(UTC)) - catalog.built_at).days
        return AttackStatus(
            available=True, version=catalog.version, techniques=len(catalog.techniques), source_url=catalog.source_url,
            source_sha256=catalog.source_sha256, built_at=catalog.built_at.isoformat(), age_days=age, error=self._error,
        )

    def technique(self, technique_id: str) -> AttackTechnique | None:
        catalog = self.catalog()
        return None if catalog is None else catalog.get(technique_id)
