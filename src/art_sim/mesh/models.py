"""Typed contracts of the Autonomous Mesh Defense control plane (findings, patches, policy, results).

Everything here is data. Models propose; the deterministic policy, validation and execution
services decide and act. No field accepts free-form commands: a change is ``set <key> from
<expected_old> to <new_value>`` on one authorised asset.
"""

from __future__ import annotations

import json
from datetime import datetime
from enum import IntEnum, StrEnum
from hashlib import sha256
from typing import Self
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict, Field, model_validator

Scalar = bool | int | str
Config = dict[str, Scalar]


class Risk(IntEnum):
    """Ordered change risk. ``None`` wherever a risk is typed means *undetermined*."""

    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4


class Certainty(StrEnum):
    CONFIRMED = "confirmed"
    PROBABLE = "probable"
    HYPOTHETICAL = "hypothetical"
    FALSE_POSITIVE = "false_positive"
    INCONCLUSIVE = "inconclusive"


class IncidentState(StrEnum):
    DETECTED = "DETECTED"
    ANALYZING = "ANALYZING"
    PATCH_PROPOSED = "PATCH_PROPOSED"
    VALIDATING = "VALIDATING"
    VALIDATION_FAILED = "VALIDATION_FAILED"
    AWAITING_APPROVAL = "AWAITING_APPROVAL"
    APPROVED = "APPROVED"
    REJECTED = "REJECTED"
    READY_TO_EXECUTE = "READY_TO_EXECUTE"
    EXECUTING = "EXECUTING"
    EXECUTED = "EXECUTED"
    ROLLBACK_PENDING = "ROLLBACK_PENDING"
    ROLLED_BACK = "ROLLED_BACK"
    VERIFYING = "VERIFYING"
    VERIFIED = "VERIFIED"
    REGRESSION_DETECTED = "REGRESSION_DETECTED"
    BLOCKED = "BLOCKED"
    CLOSED = "CLOSED"


S = IncidentState
TRANSITIONS: dict[IncidentState, frozenset[IncidentState]] = {
    S.DETECTED: frozenset({S.ANALYZING, S.BLOCKED, S.CLOSED}),
    S.ANALYZING: frozenset({S.PATCH_PROPOSED, S.BLOCKED, S.CLOSED}),
    S.PATCH_PROPOSED: frozenset({S.VALIDATING, S.BLOCKED, S.CLOSED}),
    S.VALIDATING: frozenset({S.VALIDATION_FAILED, S.AWAITING_APPROVAL, S.READY_TO_EXECUTE, S.BLOCKED}),
    S.VALIDATION_FAILED: frozenset({S.CLOSED}),
    S.AWAITING_APPROVAL: frozenset({S.APPROVED, S.REJECTED, S.BLOCKED, S.CLOSED}),
    S.APPROVED: frozenset({S.READY_TO_EXECUTE, S.BLOCKED}),
    S.REJECTED: frozenset({S.CLOSED}),
    S.READY_TO_EXECUTE: frozenset({S.EXECUTING, S.BLOCKED, S.CLOSED}),
    S.EXECUTING: frozenset({S.EXECUTED, S.BLOCKED}),
    S.EXECUTED: frozenset({S.VERIFYING, S.BLOCKED}),
    S.VERIFYING: frozenset({S.VERIFIED, S.REGRESSION_DETECTED, S.BLOCKED}),
    S.VERIFIED: frozenset({S.CLOSED, S.REGRESSION_DETECTED}),
    S.REGRESSION_DETECTED: frozenset({S.ROLLBACK_PENDING, S.BLOCKED}),
    S.ROLLBACK_PENDING: frozenset({S.ROLLED_BACK, S.BLOCKED}),
    S.ROLLED_BACK: frozenset({S.CLOSED}),
    S.BLOCKED: frozenset({S.CLOSED}),
    S.CLOSED: frozenset(),
}


class Rule(BaseModel):
    """One declarative hardening expectation: ``config[key]`` must equal ``secure_value``."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    rule_id: str = Field(min_length=1, max_length=64)
    key: str = Field(min_length=1, max_length=64)
    secure_value: Scalar
    description: str = Field(max_length=200)
    #: impact of leaving the finding open; drives residual risk.
    severity: Risk
    #: risk of *applying the fix* (not of the finding); ``None`` = undetermined.
    change_risk: Risk | None
    reversible: bool = True

    def violated(self, config: Config) -> bool:
        """A key that is absent is *not evaluated* (never invent a finding from missing data)."""
        return self.key in config and config[self.key] != self.secure_value


class Finding(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    finding_id: UUID = Field(default_factory=uuid4)
    organization_id: str = Field(min_length=1, max_length=64)
    asset_id: str = Field(min_length=1, max_length=128)
    rule_id: str
    certainty: Certainty
    #: opaque reference (hash) to the observed state; never the state itself.
    evidence_ref: str = Field(min_length=1, max_length=128)
    detected_by: str


class RootCauseAnalysis(BaseModel):
    """Facts and inferences are kept apart on purpose; alternatives include doing nothing."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    finding_id: UUID
    facts: tuple[str, ...]
    inferences: tuple[str, ...]
    alternatives: tuple[str, ...]
    confirmed: bool


class ConfigChange(BaseModel):
    """Compare-and-set of exactly one key; the only mutation primitive the platform knows."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    key: str = Field(min_length=1, max_length=64)
    expected_old: Scalar
    new_value: Scalar


class PatchArtifact(BaseModel):
    """Versioned, hash-bound change proposal. ``proposed_by`` can never approve it."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    artifact_id: UUID = Field(default_factory=uuid4)
    organization_id: str
    asset_id: str
    environment: str
    finding_id: UUID
    rule_id: str
    changes: tuple[ConfigChange, ...] = Field(min_length=1, max_length=8)
    risk: Risk | None
    reversible: bool
    proposed_by: str
    rationale: str = Field(max_length=300)
    sha256: str = ""

    def compute_digest(self) -> str:
        body = self.model_dump(mode="json", exclude={"sha256"})
        return sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode()).hexdigest()

    @model_validator(mode="after")
    def _bind_digest(self) -> Self:
        if self.sha256 and self.sha256 != self.compute_digest():
            raise ValueError("artifact digest does not match its content")
        return self

    def sealed(self) -> PatchArtifact:
        return self.model_copy(update={"sha256": self.compute_digest()})

    def intact(self) -> bool:
        """Re-derive the digest; ``model_copy`` cannot smuggle edits past this check."""
        return bool(self.sha256) and self.sha256 == self.compute_digest()


class Policy(BaseModel):
    """Organisation-owned, versioned allowlists. Only humans edit it; agents have no tool for it."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    organization_id: str
    version: str
    expires_at: datetime
    allowed_assets: frozenset[str]
    allowed_environments: frozenset[str]
    allowed_keys: frozenset[str]
    #: Default autonomy Level 2: generate/validate proposals, require human approval to execute.
    allow_automatic_execution: bool = Field(default=False, strict=True)
    #: highest change risk when automatic execution is explicitly enabled; always capped at LOW.
    auto_max_risk: Risk = Risk.LOW
    auto_rollback: bool = True
    #: how long a verified fix is observed before the incident may close.
    observation_window_minutes: int = Field(default=30, ge=1, le=10_080)
    #: circuit breaker: at most this many executions per asset inside ``execution_window_minutes``.
    max_executions_per_asset: int = Field(default=3, ge=1, le=20)
    execution_window_minutes: int = Field(default=60, ge=1, le=1_440)
    #: a validation older than this no longer counts: the asset may have drifted since the sandbox run.
    max_validation_age_minutes: int = Field(default=1_440, ge=1, le=10_080)

    @model_validator(mode="after")
    def _cap_autonomy(self) -> Self:
        if self.auto_max_risk > Risk.LOW:
            raise ValueError("Controlled Autonomy permits automatic execution of LOW risk only")
        return self


class Approval(BaseModel):
    """Human approval bound to one artifact hash, asset, environment and time window."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    approval_id: UUID = Field(default_factory=uuid4)
    organization_id: str
    approver: str
    artifact_sha256: str
    asset_id: str
    environment: str
    granted_at: datetime
    expires_at: datetime


class PolicyDecision(StrEnum):
    ALLOW_AUTOMATIC = "ALLOW_AUTOMATIC"
    REQUIRE_HUMAN_APPROVAL = "REQUIRE_HUMAN_APPROVAL"
    DENY = "DENY"
    INSUFFICIENT_CONTEXT = "INSUFFICIENT_CONTEXT"


class PolicyResult(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    decision: PolicyDecision
    approval_valid: bool = False
    rules: tuple[str, ...]
    reasons: tuple[str, ...]
    policy_version: str

    @property
    def executable(self) -> bool:
        return self.decision is PolicyDecision.ALLOW_AUTOMATIC or (
            self.decision is PolicyDecision.REQUIRE_HUMAN_APPROVAL and self.approval_valid
        )


class ValidationStatus(StrEnum):
    PASSED = "PASSED"
    FAILED = "FAILED"
    INCONCLUSIVE = "INCONCLUSIVE"
    BLOCKED = "BLOCKED"


class ValidationRun(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    validation_id: UUID = Field(default_factory=uuid4)
    artifact_sha256: str
    status: ValidationStatus
    checks: dict[str, bool]
    environment: str
    validated_by: str
    validated_at: datetime


class ExecutionStatus(StrEnum):
    EXECUTED = "EXECUTED"
    FAILED = "FAILED"
    BLOCKED = "BLOCKED"
    ROLLED_BACK = "ROLLED_BACK"
    MANUAL_INTERVENTION = "MANUAL_INTERVENTION"


class ExecutionResult(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    execution_id: UUID = Field(default_factory=uuid4)
    artifact_sha256: str
    status: ExecutionStatus
    reasons: tuple[str, ...] = ()
    snapshot_id: str | None = None
    policy: PolicyResult | None = None
    duplicate: bool = False
    #: when the apply was attempted (None for results that never reached the asset).
    executed_at: datetime | None = None


class VerificationStatus(StrEnum):
    VERIFIED = "VERIFIED"
    NOT_FIXED = "NOT_FIXED"
    REGRESSION = "REGRESSION"
    RECURRED = "RECURRED"


class VerificationRun(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    status: VerificationStatus
    violations_before: frozenset[str]
    violations_after: frozenset[str]
    new_violations: frozenset[str]
    residual_risk: Risk | None
    verified_at: datetime
