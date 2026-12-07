"""Explicit, bounded GET-only observations of one operator-configured deployment.

The default is an offline plan. The checker never logs credentials, endpoint values or
response bodies and never approves a deployment, exercises MFA or asserts recovery.
"""
from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import math
import os
import re
import ssl
import statistics
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from time import perf_counter
from typing import Literal, Never
from urllib.parse import urlsplit

import httpx
from pydantic import BaseModel, ConfigDict, Field, model_validator

from art_sim.collector.client import normalize_origin
from art_sim.platform.health import HealthStatus
from art_sim.security.identity import ORGANIZATION_ID_PATTERN, AuthenticationMethod, Identity

MAX_RESPONSE_BYTES = 65_536
QUALIFICATION = "Point-in-time read-only observations; MFA, negative tenant tests, recovery and production acceptance are not proved."
_READY_CHECKS = frozenset({"database", "broker", "secret_provider", "identity_provider", "rate_limiter", "audit",
                           "token_revocation", "telemetry", "inventory", "mesh", "detection"})
_PATHS = {"health": "/health", "identity": "/api/v1/identity", "inventory": "/api/v1/inventory",
          "operations": "/api/v1/operations/summary", "readiness": "/readiness"}


@dataclass(frozen=True)
class DeploymentOptions:
    api_origin: str | None = None
    organization: str | None = None
    surface: Literal["edge", "internal"] = "edge"
    samples: int = 1
    interval_seconds: float = 1.0
    allow_loopback_http: bool = False
    ca_file: Path | None = None


class DeploymentCheck(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    check: str = Field(pattern=r"^[a-z0-9-]{1,64}$")
    status: Literal["not_run", "passed", "failed"] = "not_run"
    reason: str = Field(default="not-run", pattern=r"^[a-z-]{1,64}$")
    milliseconds: float | None = Field(default=None, ge=0, allow_inf_nan=False)
    http_status: int | None = Field(default=None, ge=100, le=599)


class LatencyObservation(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    samples: tuple[float, ...] = Field(min_length=1, max_length=5)
    minimum_ms: float
    median_ms: float
    maximum_ms: float
    qualification: Literal["Small serial sample; no throughput, percentile or SLA claim."] = "Small serial sample; no throughput, percentile or SLA claim."


class DeploymentReport(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    generated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    mode: Literal["plan", "live"]
    surface: Literal["edge", "internal"]
    target_sha256: str | None = None
    network_checked: bool = False
    requests_attempted: int = Field(default=0, ge=0, le=9)
    all_checks_passed: bool = False
    production_ready: Literal[False] = False
    method: Literal["GET"] = "GET"
    checks: tuple[DeploymentCheck, ...]
    operations_latency: LatencyObservation | None = None
    qualification: str = QUALIFICATION


class _Inventory(BaseModel):
    data_source: Literal["tenant-inventory"]
    durable: bool = Field(strict=True)
    assets: int = Field(strict=True, ge=0)
    relationships: int = Field(strict=True, ge=0)
    findings: int = Field(strict=True, ge=0)


class _Counts(BaseModel):
    open: int = Field(strict=True, ge=0)
    investigating: int = Field(strict=True, ge=0)
    resolved: int = Field(strict=True, ge=0)
    closed: int = Field(strict=True, ge=0)


class _Storage(BaseModel):
    retained_bytes: int = Field(strict=True, ge=0)
    replay_ids: int = Field(strict=True, ge=0)
    retained_byte_limit: int = Field(strict=True, gt=0)
    replay_id_limit: int = Field(strict=True, gt=0)


class _Operations(BaseModel):
    data_source: Literal["tenant-security-observations"]
    durable: bool = Field(strict=True)
    events: int = Field(strict=True, ge=0)
    detections: int = Field(strict=True, ge=0)
    incidents: int = Field(strict=True, ge=0)
    active_incidents: int = Field(strict=True, ge=0)
    incident_status_counts: _Counts
    storage: _Storage

    @model_validator(mode="after")
    def consistent_counts(self) -> _Operations:
        counts = self.incident_status_counts
        if self.incidents != counts.open + counts.investigating + counts.resolved + counts.closed or self.active_incidents != counts.open + counts.investigating:
            raise ValueError("Incident counts are inconsistent")
        return self


class _Refusal(Exception):
    def __init__(self, reason: str, status: int | None = None) -> None:
        super().__init__(reason)
        self.reason, self.status = reason, status


def _origin(options: DeploymentOptions, *, required: bool) -> str | None:
    if (options.surface not in {"edge", "internal"} or type(options.samples) is not int or not 1 <= options.samples <= 5
        or isinstance(options.interval_seconds, bool) or not math.isfinite(options.interval_seconds) or not 1 <= options.interval_seconds <= 5):
        raise ValueError("Invalid deployment options")
    if options.organization is not None and re.fullmatch(ORGANIZATION_ID_PATTERN, options.organization) is None:
        raise ValueError("Invalid organization")
    if options.api_origin is None:
        if required:
            raise ValueError("Live origin is required")
        return None
    if "?" in options.api_origin or "#" in options.api_origin:
        raise ValueError("Origin cannot contain a query or fragment")
    normalized = normalize_origin(options.api_origin)
    if urlsplit(normalized).scheme == "http" and not options.allow_loopback_http:
        raise ValueError("Loopback HTTP requires explicit permission")
    if required and options.organization is None:
        raise ValueError("Live organization is required")
    return normalized


def _stages(options: DeploymentOptions) -> list[str]:
    return ["health", "identity", "inventory", "operations", *(f"operations-sample-{i}" for i in range(2, options.samples + 1)), "readiness"]


def _target(origin: str | None, organization: str | None) -> str | None:
    return hashlib.sha256(f"{origin}\x00{organization}".encode()).hexdigest() if origin is not None and organization is not None else None


def _configuration_failure(surface: Literal["edge", "internal"], mode: Literal["plan", "live"]) -> DeploymentReport:
    return DeploymentReport(mode=mode, surface=surface if surface in {"edge", "internal"} else "edge",
        checks=(DeploymentCheck(check="configuration", status="failed", reason="configuration-invalid"),))


def plan_deployment(options: DeploymentOptions | None = None) -> DeploymentReport:
    """Build a static plan without reading environment credentials, CA files or the network."""
    options = options or DeploymentOptions()
    try:
        origin = _origin(options, required=False)
    except Exception:  # noqa: BLE001 - option diagnostics must never reflect arbitrary input values
        return _configuration_failure(options.surface, "plan")
    return DeploymentReport(mode="plan", surface=options.surface, target_sha256=_target(origin, options.organization),
                            checks=tuple(DeploymentCheck(check=stage) for stage in _stages(options)))


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON field")
        result[key] = value
    return result


def _nonfinite(_: str) -> Never:
    raise ValueError("Nonfinite JSON number")


def _headers_valid(headers: httpx.Headers, *, private: bool, https: bool) -> bool:
    if (headers.get("X-Content-Type-Options", "").lower() != "nosniff"
        or headers.get("X-Frame-Options", "").upper() != "DENY"
        or headers.get("Referrer-Policy", "").lower() != "no-referrer"):
        return False
    if private:
        cache = {part.strip().lower() for part in headers.get("Cache-Control", "").split(",")}
        csp_parts = [" ".join(part.lower().split()) for part in headers.get("Content-Security-Policy", "").split(";") if part.strip()]
        csp_names = [part.split(" ", 1)[0] for part in csp_parts]
        if len(csp_names) != len(set(csp_names)):
            return False
        csp = set(csp_parts)
        if "no-store" not in cache or not {"default-src 'none'", "frame-ancestors 'none'"} <= csp:
            return False
    if https:
        if len(headers.get_list("Strict-Transport-Security")) != 1:
            return False
        directives: dict[str, str] = {}
        for part in headers.get("Strict-Transport-Security", "").split(";"):
            if not part.strip():
                continue
            name, separator, value = part.partition("=")
            name = name.strip().lower()
            if name in directives:
                return False
            if name == "includesubdomains" and separator:
                return False
            directives[name] = value.strip() if separator else ""
        age = directives.get("max-age", "")
        if re.fullmatch(r'(?:[0-9]{1,10}|"[0-9]{1,10}")', age) is None:
            return False
        if int(age.strip('"')) < 31_536_000 or "includesubdomains" not in directives:
            return False
    return True


async def _read(
    client: httpx.AsyncClient, path: str, token: str | None, *, expected: int, https: bool,
) -> tuple[object, float, int]:
    started = perf_counter()
    client.cookies.clear()
    async with asyncio.timeout(10), client.stream("GET", path, headers={"Authorization": f"Bearer {token}"} if token else {}) as response:
        if response.status_code != expected:
            raise _Refusal("unexpected-status", response.status_code)
        if not _headers_valid(response.headers, private=token is not None, https=https):
            raise _Refusal("unsafe-headers", response.status_code)
        if response.headers.get("Content-Encoding", "identity").lower() != "identity":
            raise _Refusal("invalid-response", response.status_code)
        declared = response.headers.get("Content-Length")
        if declared is not None and (not declared.isascii() or not declared.isdecimal() or len(declared) > 10 or int(declared) > MAX_RESPONSE_BYTES):
            raise _Refusal("response-budget", response.status_code)
        body = bytearray()
        async for chunk in response.aiter_bytes():
            if len(body) + len(chunk) > MAX_RESPONSE_BYTES:
                raise _Refusal("response-budget", response.status_code)
            body.extend(chunk)
        if expected == 404:
            return None, (perf_counter() - started) * 1000, response.status_code
        if response.headers.get("Content-Type", "").split(";", 1)[0].strip().lower() != "application/json":
            raise _Refusal("invalid-json", response.status_code)
        try:
            payload = json.loads(bytes(body).decode("utf-8"), object_pairs_hook=_unique_object, parse_constant=_nonfinite)
        except (ValueError, UnicodeError, RecursionError) as error:
            raise _Refusal("invalid-json", response.status_code) from error
    return payload, (perf_counter() - started) * 1000, response.status_code


def _validate(stage: str, payload: object, options: DeploymentOptions) -> None:
    try:
        if stage == "health":
            health = HealthStatus.model_validate(payload)
            if health.status != "ok" or health.checks.get("process") != "ok" or any(state != "ok" for state in health.checks.values()):
                raise _Refusal("unhealthy")
        elif stage == "identity":
            identity = Identity.model_validate(payload)
            if identity.organization_id != options.organization:
                raise _Refusal("tenant-mismatch")
            if identity.authentication.method is not AuthenticationMethod.OIDC:
                raise _Refusal("oidc-required")
        elif stage == "inventory":
            inventory = _Inventory.model_validate(payload)
            if not inventory.durable:
                raise _Refusal("not-durable")
        elif stage.startswith("operations"):
            operations = _Operations.model_validate(payload)
            if not operations.durable:
                raise _Refusal("not-durable")
            storage = operations.storage
            if storage.retained_bytes > storage.retained_byte_limit or storage.replay_ids > storage.replay_id_limit:
                raise _Refusal("capacity-exceeded")
        elif options.surface == "internal":
            readiness = HealthStatus.model_validate(payload)
            if readiness.status != "ok" or not _READY_CHECKS <= readiness.checks.keys() or any(state != "ok" for state in readiness.checks.values()):
                raise _Refusal("unhealthy")
    except _Refusal:
        raise
    except Exception as error:
        raise _Refusal("invalid-response") from error


async def check_deployment(
    options: DeploymentOptions, *, token: str | None,
    transport: httpx.AsyncBaseTransport | None = None,
    sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
) -> DeploymentReport:
    """Perform only fixed GETs after explicit caller opt-in; no retries or automatic discovery."""
    try:
        origin = _origin(options, required=True)
        if not token or len(token) > 16_384 or any(not 33 <= ord(char) <= 126 for char in token):
            return DeploymentReport(mode="live", surface=options.surface,
                checks=(DeploymentCheck(check="credential", status="failed", reason="credential-unavailable"),))
        context = ssl.create_default_context(cafile=str(options.ca_file) if options.ca_file else None)
    except Exception:  # noqa: BLE001 - configuration/CA diagnostics must not echo credential-like input
        return _configuration_failure(options.surface, "live")
    if origin is None:
        return _configuration_failure(options.surface, "live")
    https = urlsplit(origin).scheme == "https"
    stages = _stages(options)
    checks = [DeploymentCheck(check=stage) for stage in stages]
    attempted = 0
    timings: list[float] = []
    index = 0
    try:
        async with asyncio.timeout(60), httpx.AsyncClient(base_url=origin, verify=context, follow_redirects=False, trust_env=False,
            transport=transport, headers={"Accept": "application/json", "Accept-Encoding": "identity"},
            timeout=httpx.Timeout(8, connect=4), limits=httpx.Limits(max_connections=1, max_keepalive_connections=1)) as client:
            for index, stage in enumerate(stages):
                if stage.startswith("operations-sample"):
                    await sleep(options.interval_seconds)
                name = "operations" if stage.startswith("operations") else stage
                private = name in {"identity", "inventory", "operations"}
                expected = 404 if stage == "readiness" and options.surface == "edge" else 200
                attempted += 1
                payload, elapsed, status = await _read(client, _PATHS[name], token if private else None, expected=expected, https=https)
                _validate(stage, payload, options)
                checks[index] = DeploymentCheck(check=stage, status="passed", reason="ok", milliseconds=round(elapsed, 3), http_status=status)
                if name == "operations":
                    timings.append(round(elapsed, 3))
    except _Refusal as error:
        checks[index] = DeploymentCheck(check=stages[index], status="failed", reason=error.reason, http_status=error.status)
    except TimeoutError:
        checks[index] = DeploymentCheck(check=stages[index], status="failed", reason="time-budget")
    except Exception:  # noqa: BLE001 - transport failures may contain full URLs and response bodies
        checks[index] = DeploymentCheck(check=stages[index], status="failed", reason="transport-unavailable")
    latency = LatencyObservation(samples=tuple(timings), minimum_ms=min(timings), median_ms=statistics.median(timings), maximum_ms=max(timings)) if timings else None
    return DeploymentReport(mode="live", surface=options.surface, target_sha256=_target(origin, options.organization),
        network_checked=attempted > 0, requests_attempted=attempted,
        all_checks_passed=all(check.status == "passed" for check in checks), checks=tuple(checks), operations_latency=latency)


class _SafeParser(argparse.ArgumentParser):
    def error(self, message: str) -> Never:
        self.exit(2, "Invalid deployment-check arguments; use --help.\n")


def main(argv: list[str] | None = None) -> int:
    parser = _SafeParser(description=__doc__)
    parser.add_argument("--live", action="store_true", help="Explicitly allow bounded fixed GET requests")
    parser.add_argument("--api-origin", help="Configured API HTTPS origin, without credentials, path, query or fragment")
    parser.add_argument("--organization", help="Expected verified tenant organization identifier")
    parser.add_argument("--surface", choices=["edge", "internal"], default="edge")
    parser.add_argument("--allow-loopback-http", action="store_true", help="Explicitly permit HTTP only to loopback rehearsal services")
    parser.add_argument("--ca-file", type=Path, help="Optional trusted CA bundle; never disables TLS verification")
    parser.add_argument("--samples", type=int, default=1, help="Serial operations-summary samples, 1..5")
    parser.add_argument("--interval-seconds", type=float, default=1, help="Delay between repeated samples, 1..5 seconds")
    arguments = parser.parse_args(argv)
    options = DeploymentOptions(arguments.api_origin, arguments.organization, arguments.surface, arguments.samples,
                                arguments.interval_seconds, arguments.allow_loopback_http, arguments.ca_file)
    if not arguments.live:
        report = plan_deployment(options)
    else:
        try:
            _origin(options, required=True)
            token = os.getenv("ART_PILOT_ACCESS_TOKEN")
            report = asyncio.run(check_deployment(options, token=token))
        except Exception:  # noqa: BLE001 - CLI diagnostics must never print arbitrary exceptions or input
            report = _configuration_failure(options.surface, "live")
    print(report.model_dump_json(indent=2))
    return 0 if report.all_checks_passed or report.mode == "plan" and all(check.status == "not_run" for check in report.checks) else 2
