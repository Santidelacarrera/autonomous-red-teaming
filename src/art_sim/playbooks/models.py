"""Evidence-bound playbook records shared by detection, persistence and the console."""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict, Field, field_validator


class StepStatus(StrEnum):
    COMPLETED = "completed"
    SKIPPED = "skipped"
    BLOCKED = "blocked"
    FAILED = "failed"


class PlaybookStatus(StrEnum):
    COMPLETED = "completed"
    PARTIAL = "partial"
    BLOCKED = "blocked"


class InvestigationTool(StrEnum):
    INVENTORY_CONTEXT = "inventory_context"
    FINDING_PRIORITIES = "finding_priorities"
    ATTACK_PATHS = "attack_paths"
    RESPONSE_RECOMMENDATIONS = "response_recommendations"
    VERIFICATION_EVIDENCE = "verification_evidence"


class PlaybookStep(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    agent_id: str = Field(pattern=r"^agent:[a-z_]{1,40}$")
    tool: InvestigationTool
    status: StepStatus
    evidence_refs: tuple[str, ...] = Field(default=(), max_length=30)
    detail: str = Field(min_length=1, max_length=512)
    duration_ms: float | None = Field(default=None, ge=0, le=3_600_000, allow_inf_nan=False)

    @field_validator("evidence_refs")
    @classmethod
    def references(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        if any(not ref or len(ref) > 256 or any(ord(c) < 32 for c in ref) for ref in value):
            raise ValueError("invalid evidence reference")
        return value


class PlaybookRun(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    run_id: UUID = Field(default_factory=uuid4)
    playbook_id: str = Field(pattern=r"^[a-z][a-z0-9-]{0,63}$")
    version: str = Field(default="1.0", pattern=r"^[0-9]+\.[0-9]+$")
    trigger_incident_id: UUID
    incident_version: int = Field(strict=True, ge=1)
    inventory_digest: str = Field(pattern=r"^[0-9a-f]{64}$")
    status: PlaybookStatus
    generated_at: datetime
    steps: tuple[PlaybookStep, ...] = Field(min_length=1, max_length=12)
    recommendations: tuple[str, ...] = Field(max_length=20)
    automatic_execution: bool = False

    @field_validator("automatic_execution")
    @classmethod
    def no_execution(cls, value: bool) -> bool:
        if value:
            raise ValueError("investigation playbooks cannot execute infrastructure changes")
        return value

    @field_validator("generated_at")
    @classmethod
    def aware_time(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("playbook timestamps must be timezone aware")
        return value

    @field_validator("recommendations")
    @classmethod
    def bounded_recommendations(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        if any(not item.strip() or len(item) > 512 for item in value):
            raise ValueError("recommendations must be bounded, nonempty text")
        return value
