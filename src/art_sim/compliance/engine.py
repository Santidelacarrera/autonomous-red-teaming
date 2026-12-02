"""Evidence assessment: check what exists, never assume it, never certify it."""

from __future__ import annotations

import os
from collections.abc import Iterable, Mapping
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from pathlib import Path
from typing import Protocol

from art_sim.compliance.catalog import CAPABILITIES, CONTROLS
from art_sim.compliance.models import (
    Attestation,
    Capability,
    ComplianceReport,
    ControlAssessment,
    ControlMapping,
    ControlStatus,
    EvidenceItem,
    EvidenceKind,
    ExecutionResult,
    Framework,
)

DISCLAIMERS: tuple[str, ...] = (
    "Evidence availability is not an audit opinion, attestation or certification.",
    ("Control identifiers belong to their frameworks; titles here are short paraphrases. "
    "Consult the official standards for the authoritative text."),
    ("Artifact presence shows a mechanism exists in the repository; it does not show it runs in your "
    "production environment. Production facts require operator attestations."),
    ("Controls marked out_of_platform_scope or no_evidence need organizational or infrastructure "
    "evidence that this platform cannot produce."),
)

DEFAULT_ATTESTATION_MAX_AGE = timedelta(days=365)


class ArtifactInspector(Protocol):
    """Reads the existence and content hash of an evidence artifact."""

    def inspect(self, path: str) -> tuple[bool, str | None]:
        """Return (present, sha256-of-file-or-None-for-directories)."""


EVIDENCE_ROOT_ENV = "ART_COMPLIANCE_EVIDENCE_ROOT"


def evidence_root_from_environment(default: Path | None = None) -> Path | None:
    """Directory holding the evidence artifacts, or None when none is available.

    ``ART_COMPLIANCE_EVIDENCE_ROOT`` wins; ``default`` (a source checkout) is only for development.
    A root that is not an existing directory is unavailable: callers must report that, never guess a path.
    """
    configured = os.getenv(EVIDENCE_ROOT_ENV)
    root = Path(configured) if configured else default
    return root if root is not None and root.is_dir() else None


class FilesystemInspector:
    """Inspect artifacts below a root directory; paths escaping it are treated as absent."""

    def __init__(self, root: Path) -> None:
        self._root = root.resolve()

    def inspect(self, path: str) -> tuple[bool, str | None]:
        try:
            target = (self._root / path).resolve()
            target.relative_to(self._root)
        except (ValueError, OSError):
            return False, None
        if target.is_file():
            return True, sha256(target.read_bytes()).hexdigest()
        if target.is_dir():
            return True, None
        return False, None


class ComplianceEngine:
    """Map capabilities to controls and report evidence availability with explicit gaps."""

    def __init__(
        self,
        inspector: ArtifactInspector,
        *,
        capabilities: tuple[Capability, ...] = CAPABILITIES,
        controls: tuple[ControlMapping, ...] = CONTROLS,
        attestation_max_age: timedelta = DEFAULT_ATTESTATION_MAX_AGE,
    ) -> None:
        self._inspector = inspector
        self._capabilities = {c.capability_id: c for c in capabilities}
        self._controls = controls
        self._max_age = attestation_max_age
        unknown = {cid for ctl in controls for cid in ctl.capabilities} - self._capabilities.keys()
        if unknown:
            raise ValueError(f"Controls reference unknown capabilities: {sorted(unknown)}")

    def assess(
        self,
        *,
        frameworks: Iterable[Framework] | None = None,
        attestations: Iterable[Attestation] = (),
        test_results: Mapping[str, bool] | None = None,
        now: datetime | None = None,
    ) -> ComplianceReport:
        """Assess every control of the selected frameworks (all when omitted)."""
        moment = now or datetime.now(UTC)
        selected = set(frameworks) if frameworks is not None else set(Framework)
        valid_attestations = self._valid_attestations(attestations, moment)
        results = test_results or {}
        evidence_by_capability = {
            cid: self._capability_evidence(cap, valid_attestations, results)
            for cid, cap in self._capabilities.items()
        }
        assessments = tuple(
            self._assess_control(ctl, evidence_by_capability)
            for ctl in self._controls
            if ctl.framework in selected
        )
        summary: dict[str, dict[str, int]] = {}
        for fw in sorted(selected, key=lambda f: f.value):
            counts = {s.value: 0 for s in ControlStatus}
            for a in assessments:
                if a.framework is fw:
                    counts[a.status.value] += 1
            summary[fw.value] = counts
        return ComplianceReport(
            generated_at=moment,
            assessments=assessments,
            summary=summary,
            test_results_supplied=test_results is not None,
            disclaimers=DISCLAIMERS,
        )

    # ------------------------------------------------------------------ internals
    def _valid_attestations(
        self, attestations: Iterable[Attestation], now: datetime
    ) -> dict[str, Attestation]:
        """Keep the newest attestation per requirement that is neither future-dated nor stale."""
        newest: dict[str, Attestation] = {}
        for item in attestations:
            if not item.attested_by.strip() or not item.reference.strip():
                continue  # an attestation without an owner or a reference is not evidence
            if item.attested_at > now or now - item.attested_at > self._max_age:
                continue
            current = newest.get(item.requirement_id)
            if current is None or item.attested_at > current.attested_at:
                newest[item.requirement_id] = item
        return newest

    def _capability_evidence(
        self,
        capability: Capability,
        attestations: Mapping[str, Attestation],
        results: Mapping[str, bool],
    ) -> tuple[EvidenceItem, ...]:
        items: list[EvidenceItem] = []
        for art in capability.artifacts:
            present, digest = self._inspector.inspect(art.path)
            execution: ExecutionResult | None = None
            detail = art.description
            if art.kind is EvidenceKind.TEST and present:
                outcome = results.get(art.path)
                execution = (
                    ExecutionResult.NOT_SUPPLIED
                    if outcome is None
                    else ExecutionResult.PASSED
                    if outcome
                    else ExecutionResult.FAILED
                )
            items.append(
                EvidenceItem(capability.capability_id, art.kind, art.path, present, digest, execution, detail)
            )
        for req in capability.operational:
            att = attestations.get(req.requirement_id)
            items.append(
                EvidenceItem(
                    capability.capability_id,
                    EvidenceKind.OPERATIONAL,
                    req.requirement_id,
                    att is not None,
                    None,
                    None,
                    req.description
                    if att is None
                    else f"{req.description} (attested by {att.attested_by} on "
                    f"{att.attested_at.date().isoformat()}, ref {att.reference})",
                )
            )
        return tuple(items)

    @staticmethod
    def _gap(item: EvidenceItem) -> str | None:
        if not item.present:
            what = "operator attestation missing or stale" if item.kind is EvidenceKind.OPERATIONAL else "artifact missing"
            return f"{item.ref}: {what}"
        if item.execution is ExecutionResult.FAILED:
            return f"{item.ref}: test run failed"
        if item.execution is ExecutionResult.NOT_SUPPLIED:
            return f"{item.ref}: test execution result not supplied"
        return None

    def _assess_control(
        self,
        control: ControlMapping,
        evidence_by_capability: Mapping[str, tuple[EvidenceItem, ...]],
    ) -> ControlAssessment:
        if control.organizational:
            return ControlAssessment(
                control.framework, control.control_id, control.title, ControlStatus.OUT_OF_PLATFORM_SCOPE,
                (), (), ("organizational evidence required",), control.note,
            )
        evidence = tuple(item for cid in control.capabilities for item in evidence_by_capability[cid])
        if not evidence:
            return ControlAssessment(
                control.framework, control.control_id, control.title, ControlStatus.NO_EVIDENCE,
                control.capabilities, (), ("no platform capability evidences this control",), control.note,
            )
        gaps = tuple(g for item in evidence if (g := self._gap(item)) is not None)
        usable = [item for item in evidence if item.present and item.execution is not ExecutionResult.FAILED]
        status = (
            ControlStatus.EVIDENCE_AVAILABLE
            if not gaps
            else ControlStatus.PARTIAL_EVIDENCE
            if usable
            else ControlStatus.NO_EVIDENCE
        )
        return ControlAssessment(
            control.framework, control.control_id, control.title, status,
            control.capabilities, evidence, gaps, control.note,
        )
