"""Compliance evidence model: what the platform can prove, never what an auditor concludes.

The engine maps platform capabilities to control identifiers of public frameworks and reports
whether *evidence is available*. It deliberately never says "compliant" or "certified": that is
an auditor's opinion, and several controls (policies, people, incident response) are not
something software can evidence at all.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import StrEnum


class Framework(StrEnum):
    """Frameworks whose control identifiers are referenced (titles are our own short words)."""

    SOC2 = "soc2-tsc"
    ISO27001 = "iso27001-2022"
    NIST_CSF = "nist-csf-2.0"
    CIS = "cis-v8"


class EvidenceKind(StrEnum):
    """How a piece of evidence was produced."""

    DESIGN = "design"  # documentation of the mechanism
    TEST = "test"  # automated test that exercises the mechanism
    CONFIGURATION = "configuration"  # code/config/pipeline that implements it
    OPERATIONAL = "operational"  # only the operator can supply it (production facts)


class ExecutionResult(StrEnum):
    """Whether a TEST artifact was actually executed and what happened."""

    PASSED = "passed"
    FAILED = "failed"
    NOT_SUPPLIED = "not_supplied"  # the file exists; nobody told us it was run


class ControlStatus(StrEnum):
    """Evidence availability for one control. None of these mean "compliant"."""

    EVIDENCE_AVAILABLE = "evidence_available"
    PARTIAL_EVIDENCE = "partial_evidence"
    NO_EVIDENCE = "no_evidence"
    OUT_OF_PLATFORM_SCOPE = "out_of_platform_scope"


@dataclass(frozen=True, slots=True)
class Artifact:
    """A repository-relative file or directory that evidences a capability."""

    kind: EvidenceKind
    path: str
    description: str


@dataclass(frozen=True, slots=True)
class OperationalRequirement:
    """A production fact only the operator can attest (the repository cannot prove it)."""

    requirement_id: str
    description: str


@dataclass(frozen=True, slots=True)
class Capability:
    """A platform mechanism together with the evidence that backs it."""

    capability_id: str
    title: str
    artifacts: tuple[Artifact, ...]
    operational: tuple[OperationalRequirement, ...] = ()


@dataclass(frozen=True, slots=True)
class ControlMapping:
    """One framework control and the capabilities that evidence it."""

    framework: Framework
    control_id: str
    title: str
    capabilities: tuple[str, ...] = ()
    organizational: bool = False
    note: str = ""


@dataclass(frozen=True, slots=True)
class Attestation:
    """An operator statement about a production fact, kept with who made it and when."""

    requirement_id: str
    attested_by: str
    attested_at: datetime
    reference: str


@dataclass(frozen=True, slots=True)
class EvidenceItem:
    """One checked piece of evidence."""

    capability_id: str
    kind: EvidenceKind
    ref: str
    present: bool
    sha256: str | None = None
    execution: ExecutionResult | None = None
    detail: str = ""


@dataclass(frozen=True, slots=True)
class ControlAssessment:
    """Evidence availability for a single control, with every gap spelled out."""

    framework: Framework
    control_id: str
    title: str
    status: ControlStatus
    capabilities: tuple[str, ...]
    evidence: tuple[EvidenceItem, ...]
    gaps: tuple[str, ...]
    note: str = ""


@dataclass(frozen=True, slots=True)
class ComplianceReport:
    """Complete, reproducible evidence report."""

    generated_at: datetime
    assessments: tuple[ControlAssessment, ...]
    summary: dict[str, dict[str, int]]
    test_results_supplied: bool
    disclaimers: tuple[str, ...] = field(default_factory=tuple)
