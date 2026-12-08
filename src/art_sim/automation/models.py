"""No tenant-selected URLs, credentials, arbitrary commands or raw alert bodies."""
from __future__ import annotations

import re
from datetime import UTC, datetime
from typing import Literal
from urllib.parse import urlsplit
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, SecretStr, field_validator

from art_sim.security.identity import ORGANIZATION_ID_PATTERN


class Model(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


def utc(value: datetime) -> datetime:
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("An explicit timezone is required")
    return value.astimezone(UTC)


class ScheduleCreate(Model):
    scenario_id: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
    interval_minutes: int = Field(strict=True, ge=1, le=10080)
    next_due: datetime
    enabled: bool = Field(default=True, strict=True)
    _utc = field_validator("next_due")(utc)


class ScheduleUpdate(Model):
    expected_version: int = Field(strict=True, ge=1)
    enabled: bool = Field(strict=True)
    interval_minutes: int | None = Field(default=None, strict=True, ge=1, le=10080)


class NotificationCreate(Model):
    destination_id: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
    kind: Literal["incident", "simulation", "test"]
    reference_id: UUID
    status: Literal["open", "investigating", "resolved", "closed", "succeeded", "failed", "test"]
    event_id: UUID


class Destination(Model):
    """Operator-controlled configuration, never accepted from a tenant HTTP body."""
    destination_id: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
    url: SecretStr
    signing_secret: SecretStr
    organizations: frozenset[str] = Field(min_length=1, max_length=10000)

    @field_validator("url")
    @classmethod
    def https_only(cls, value: SecretStr) -> SecretStr:
        text = value.get_secret_value()
        if not text or len(text) > 2048 or "\\" in text or any(ord(c) <= 32 or ord(c) == 127 for c in text):
            raise ValueError("Invalid notification destination")
        parsed = urlsplit(text)
        if (parsed.scheme != "https" or not parsed.hostname or parsed.username is not None
            or parsed.password is not None or parsed.port not in (None, 443) or parsed.fragment or parsed.query):
            raise ValueError("Invalid notification destination")
        return value

    @field_validator("signing_secret")
    @classmethod
    def secret_length(cls, value: SecretStr) -> SecretStr:
        if not 32 <= len(value.get_secret_value()) <= 4096:
            raise ValueError("Notification signing secret must have 32..4096 characters")
        return value

    @field_validator("organizations")
    @classmethod
    def tenant_ids(cls, value: frozenset[str]) -> frozenset[str]:
        if any(re.fullmatch(ORGANIZATION_ID_PATTERN, item) is None for item in value):
            raise ValueError("Invalid destination organization allowlist")
        return value


class Schedule(Model):
    kind: Literal["schedule"] = "schedule"
    job_id: UUID
    scenario_id: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
    interval_minutes: int = Field(strict=True, ge=1, le=10080)
    next_due: datetime
    enabled: bool = Field(default=True, strict=True)
    version: int = Field(default=1, strict=True, ge=1)
    occurrence_id: UUID | None = None
    occurrence_due: datetime | None = None
    attempts: int = Field(default=0, strict=True, ge=0, le=6)
    last_error: Literal["dispatch-failed"] | None = None
    _utc = field_validator("next_due")(utc)


class Delivery(Model):
    kind: Literal["notification"] = "notification"
    job_id: UUID
    notification: NotificationCreate
    created_at: datetime
    next_due: datetime
    enabled: bool = Field(default=True, strict=True)
    version: int = Field(default=1, strict=True, ge=1)
    attempts: int = Field(default=0, strict=True, ge=0, le=6)
    state: Literal["pending", "delivered", "failed"] = "pending"
    last_error: Literal["destination-unavailable", "delivery-failed", "delivery-rejected", "attempts-exhausted"] | None = None
    _utc = field_validator("next_due", "created_at")(utc)


Job = Schedule | Delivery


def parse_job(raw: str) -> Job:
    import json
    value = json.loads(raw)
    return Schedule.model_validate(value) if value.get("kind") == "schedule" else Delivery.model_validate(value)


class Claim(Model):
    job: Schedule | Delivery
    token: UUID
