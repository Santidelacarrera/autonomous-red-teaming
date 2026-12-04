"""HTTPS-bound client; retries preserve IDs and never treat an ambiguous response as confirmed."""

from __future__ import annotations

import asyncio
import ipaddress
import json
import math
import ssl
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from pathlib import Path
from typing import Self
from urllib.parse import urlsplit, urlunsplit
from uuid import UUID, uuid4

import httpx
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from art_sim.collector.input import MAX_REQUEST_BYTES
from art_sim.detection.models import EventBatch
from art_sim.security.identity import ORGANIZATION_ID_PATTERN

MAX_RESPONSE_BYTES = 65_536
RETRY_STATUSES = frozenset({408, 429, 500, 502, 503, 504})


class CollectorError(Exception):
    """Controlled diagnostics, never raw URLs, source observations, response text or credentials."""

    def __init__(self, message: str, *, temporary: bool = False, status: int | None = None) -> None:
        super().__init__(message)
        self.temporary, self.status = temporary, status


class CollectorIdentity(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    organization_id: str = Field(pattern=ORGANIZATION_ID_PATTERN)
    collector_id: str = Field(pattern=r"^[0-9a-f]{64}$")


class DeliveryReceipt(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    accepted: int = Field(strict=True, ge=0, le=100)
    duplicates: int = Field(strict=True, ge=0, le=100)
    detections_created: int = Field(strict=True, ge=0, le=10_000)
    incidents_created: int = Field(strict=True, ge=0, le=10_000)
    incident_ids: tuple[UUID, ...] = Field(max_length=1000)
    source_basis: str = Field(default="authorized-source-observations; deterministic rules; no confirmed compromise", max_length=256)


def normalize_origin(api: str) -> str:
    """An operator supplies the API origin, not a path, query, credential or redirect target."""
    if not api or any(ord(char) <= 32 or ord(char) == 127 for char in api) or "\\" in api:
        raise CollectorError("API origin is invalid")
    try:
        parsed = urlsplit(api)
        host, port = parsed.hostname, parsed.port
    except ValueError as exc:
        raise CollectorError("API origin is invalid") from exc
    if parsed.scheme not in ("http", "https") or not host or parsed.username is not None or parsed.password is not None:
        raise CollectorError("API origin must be HTTP(S) without embedded credentials")
    if parsed.path not in ("", "/") or parsed.query or parsed.fragment or port == 0:
        raise CollectorError("Supply an API origin without a path, query or fragment")
    try:
        loopback = ipaddress.ip_address(host).is_loopback
    except ValueError:
        loopback = host == "localhost"
    if parsed.scheme == "http" and not loopback:
        raise CollectorError("Plain HTTP is permitted only for a loopback development API")
    authority = f"[{host}]" if ":" in host else host
    if port is not None and not (parsed.scheme == "https" and port == 443 or parsed.scheme == "http" and port == 80):
        authority += f":{port}"
    return urlunsplit((parsed.scheme, authority, "", "", ""))


def _retry_after(value: str | None) -> float | None:
    if value is None:
        return None
    if value.isascii() and value.isdecimal() and len(value) <= 9:
        return float(value)
    try:
        at = parsedate_to_datetime(value)
        if at.tzinfo is None:
            return None
        return max(0.0, (at.astimezone(UTC) - datetime.now(UTC)).total_seconds())
    except (ValueError, TypeError, OverflowError):
        return None


def _json_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate response field")
        result[key] = value
    return result


def _nonfinite(value: str) -> object:
    raise ValueError("Nonfinite response number")


class CollectorClient:
    """One configured origin and two fixed routes; no environment proxy or redirect delegation."""

    def __init__(
        self, api: str, token: str, *, ca_file: Path | None = None,
        transport: httpx.AsyncBaseTransport | None = None, max_attempts: int = 3,
        deadline_seconds: float = 30.0,
        sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
    ) -> None:
        self.origin = normalize_origin(api)
        if not token or len(token) > 16_384 or any(not 33 <= ord(char) <= 126 for char in token):
            raise CollectorError("Collector bearer credential is unavailable or invalid")
        if type(max_attempts) is not int or not 1 <= max_attempts <= 5:
            raise CollectorError("Retry attempts must be an integer from 1 to 5")
        if isinstance(deadline_seconds, bool) or not math.isfinite(deadline_seconds) or not 0 < deadline_seconds <= 60:
            raise CollectorError("Request deadline must be greater than zero and at most 60 seconds")
        try:
            context = ssl.create_default_context(cafile=str(ca_file) if ca_file is not None else None)
        except (OSError, ssl.SSLError) as exc:
            raise CollectorError("The configured CA bundle could not be loaded") from exc
        self._client = httpx.AsyncClient(
            base_url=self.origin, headers={"Authorization": f"Bearer {token}", "Accept": "application/json", "Accept-Encoding": "identity"},
            verify=context, follow_redirects=False, trust_env=False, transport=transport,
            timeout=httpx.Timeout(10.0, connect=5.0), limits=httpx.Limits(max_connections=1, max_keepalive_connections=1),
        )
        self._attempts, self._deadline, self._sleep = max_attempts, deadline_seconds, sleep

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(self, *args: object) -> None:
        await self._client.aclose()

    async def identity(self) -> CollectorIdentity:
        payload = await self._request("GET", "/api/v1/telemetry/identity")
        try:
            return CollectorIdentity.model_validate(payload)
        except ValidationError as exc:
            raise CollectorError("The API did not confirm a valid collector identity") from exc

    async def send_batch(self, batch: EventBatch) -> DeliveryReceipt:
        body = batch.model_dump_json().encode("utf-8")
        if len(body) > MAX_REQUEST_BYTES:
            raise CollectorError("Observation batch exceeds the request byte budget")
        payload = await self._request("POST", "/api/v1/telemetry/events", body)
        try:
            receipt = DeliveryReceipt.model_validate(payload)
            if receipt.accepted + receipt.duplicates != len(batch.events):
                raise ValueError("Receipt does not cover the whole batch")
            return receipt
        except (ValidationError, ValueError) as exc:
            raise CollectorError("Delivery was not confirmed by a complete receipt; replay the same IDs", temporary=True) from exc

    async def _request(self, method: str, path: str, body: bytes | None = None) -> object:
        request_id = str(uuid4())
        try:
            async with asyncio.timeout(self._deadline):
                for attempt in range(self._attempts):
                    retry: float | None = None
                    try:
                        self._client.cookies.clear()
                        async with self._client.stream(
                            method, path, content=body,
                            headers={"X-Request-ID": request_id, **({"Content-Type": "application/json"} if body is not None else {})},
                        ) as response:
                            if response.status_code in RETRY_STATUSES:
                                retry = _retry_after(response.headers.get("Retry-After"))
                                if retry is None:
                                    retry = float(2 ** attempt)
                                if retry > 10:
                                    raise CollectorError("The API requested a longer wait; retry later with the same checkpoint", temporary=True, status=response.status_code)
                                if attempt + 1 == self._attempts:
                                    raise CollectorError("Delivery was not confirmed after bounded retries; keep the checkpoint", temporary=True, status=response.status_code)
                            elif response.status_code != (202 if method == "POST" else 200):
                                raise CollectorError(f"Collector API refused the operation (HTTP {response.status_code})", status=response.status_code)
                            else:
                                if response.headers.get("Content-Type", "").split(";", 1)[0].strip().lower() != "application/json":
                                    raise CollectorError("The API response is not a valid JSON receipt", temporary=True)
                                if response.headers.get("Content-Encoding", "identity").lower() != "identity":
                                    raise CollectorError("Compressed collector responses are not accepted", temporary=True)
                                declared = response.headers.get("Content-Length")
                                if declared is not None and (len(declared) > 32 or not declared.isascii() or not declared.isdecimal() or len(declared.lstrip("0")) > 6 or int(declared) > MAX_RESPONSE_BYTES):
                                    raise CollectorError("The API response exceeds its byte budget", temporary=True)
                                data = bytearray()
                                async for chunk in response.aiter_bytes():
                                    if len(data) + len(chunk) > MAX_RESPONSE_BYTES:
                                        raise CollectorError("The API response exceeds its byte budget", temporary=True)
                                    data.extend(chunk)
                                try:
                                    return json.loads(bytes(data), object_pairs_hook=_json_object, parse_constant=_nonfinite)
                                except (ValueError, UnicodeError, RecursionError) as exc:
                                    raise CollectorError("The API response could not confirm delivery; replay the same IDs", temporary=True) from exc
                    except httpx.HTTPError as exc:
                        if attempt + 1 == self._attempts:
                            raise CollectorError("Delivery was not confirmed after a transport failure; replay the same IDs", temporary=True) from exc
                        retry = float(2 ** attempt)
                    if retry is not None:
                        await self._sleep(retry)
        except TimeoutError as exc:
            raise CollectorError("The request deadline expired; replay the unconfirmed batch with the same IDs", temporary=True) from exc
        raise CollectorError("Delivery was not confirmed", temporary=True)
