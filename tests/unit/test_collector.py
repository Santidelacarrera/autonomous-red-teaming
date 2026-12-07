"""Authorized observation delivery: bounded inputs, fixed origins and durable replay cursors."""
from __future__ import annotations

import asyncio
import json
import os
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import uuid4

import httpx
import pytest

from art_sim.collector import CollectorClient, CollectorError, prepare_input
from art_sim.collector.checkpoint import checkpoint_lock, deliver, load_checkpoint
from art_sim.collector.cli import main
from art_sim.collector.client import CollectorIdentity, normalize_origin
from art_sim.collector.input import MAX_INPUT_BYTES, MAX_REQUEST_BYTES, CollectorInputError

IDENTITY = {"organization_id": "acme", "collector_id": "a" * 64}
TOKEN = "mock-opaque-collector-credential"


def event() -> dict[str, object]:
    return {"event_id": str(uuid4()), "asset_id": str(uuid4()),
            "occurred_at": (datetime.now(UTC)-timedelta(minutes=1)).isoformat(), "source": "approved-export",
            "category": "configuration", "control": "public_access", "configuration_state": "insecure",
            "evidence_refs": ["export:private-reference"]}


def input_file(tmp_path: Path, count: int = 1) -> Path:
    path = tmp_path / "observations.json"
    path.write_text(json.dumps({"events": [event() for _ in range(count)]}), encoding="utf-8")
    return path


def receipt(request: httpx.Request, *, duplicate: bool = False) -> httpx.Response:
    count = len(json.loads(request.content)["events"])
    return httpx.Response(202, json={"accepted": 0 if duplicate else count, "duplicates": count if duplicate else 0,
                                    "detections_created": 0, "incidents_created": 0, "incident_ids": []})


async def no_sleep(_: float) -> None:
    pass


def test_preparation_preserves_ids_splits_by_bytes_and_has_stable_normalized_fingerprint(tmp_path: Path) -> None:
    values = [event() for _ in range(101)]
    for value in values:
        value["evidence_refs"] = ["Ω" * 256] * 8
    first, second = tmp_path / "one.json", tmp_path / "two.json"
    first.write_text(json.dumps({"events": values}), encoding="utf-8")
    second.write_text(json.dumps({"events": values}, indent=2, sort_keys=True), encoding="utf-8")
    prepared = prepare_input(first)
    assert prepared.source_sha256 == prepare_input(second).source_sha256
    assert prepared.manifest_sha256 == prepare_input(second).manifest_sha256
    assert prepared.event_count == 101 and len(prepared.batches) > 2
    assert all(len(batch.events) <= 100 and len(batch.model_dump_json().encode()) <= MAX_REQUEST_BYTES for batch in prepared.batches)
    assert [str(item.event_id) for batch in prepared.batches for item in batch.events] == [item["event_id"] for item in values]


@pytest.mark.parametrize("fault", ["duplicate-id", "duplicate-field", "credential-field", "oversize"])
def test_invalid_document_is_rejected_before_any_delivery(tmp_path: Path, fault: str) -> None:
    path = input_file(tmp_path, 2)
    data = json.loads(path.read_text())
    if fault == "duplicate-id":
        data["events"][1]["event_id"] = data["events"][0]["event_id"]
    if fault == "credential-field":
        data["events"][0]["password"] = "never-print-this-source-secret"
    path.write_text(json.dumps(data), encoding="utf-8")
    if fault == "duplicate-field":
        path.write_text('{"events":[],"events":' + json.dumps(data["events"]) + '}', encoding="utf-8")
    if fault == "oversize":
        path.write_bytes(b" " * (MAX_INPUT_BYTES + 1))
    with pytest.raises(CollectorInputError) as error:
        prepare_input(path)
    assert "never-print-this-source-secret" not in str(error.value)


@pytest.mark.parametrize("origin", [
    "http://example.com", "file://localhost/api", "https://example.com/api/v1", "https://user:private@example.com",
    "https://example.com?token=private", "https://example.com#token", "https://example.com\\@another.com", "https://example.com\r\nX:private",
])
def test_credential_destinations_are_explicit_origins_only(origin: str) -> None:
    with pytest.raises(CollectorError) as error:
        normalize_origin(origin)
    assert "private" not in str(error.value)


@pytest.mark.parametrize("origin,expected", [("https://API.example.com:443/", "https://api.example.com"), ("http://127.0.0.1:8080", "http://127.0.0.1:8080"), ("http://[::1]:8080", "http://[::1]:8080")])
def test_origin_normalization_preserves_only_the_configured_destination(origin: str, expected: str) -> None:
    assert normalize_origin(origin) == expected


async def test_retries_send_identical_ids_and_honor_retry_after_without_cookie_or_redirect_delegation(tmp_path: Path) -> None:
    requests: list[httpx.Request] = []
    sleeps: list[float] = []

    async def pause(seconds: float) -> None:
        sleeps.append(seconds)

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        if len(requests) == 1:
            return httpx.Response(429, headers={"Retry-After": "2", "Set-Cookie": "credential=do-not-forward"})
        return receipt(request)

    prepared = prepare_input(input_file(tmp_path))
    async with CollectorClient("https://api.example.com", TOKEN, transport=httpx.MockTransport(handler), sleep=pause) as client:
        result = await client.send_batch(prepared.batches[0])
    assert result.accepted == 1 and sleeps == [2]
    assert requests[0].content == requests[1].content
    assert requests[0].headers["X-Request-ID"] == requests[1].headers["X-Request-ID"]
    assert requests[1].headers["Authorization"] == f"Bearer {TOKEN}" and "Cookie" not in requests[1].headers
    assert all(str(request.url) == "https://api.example.com/api/v1/telemetry/events" for request in requests)


@pytest.mark.parametrize("status", [301, 401, 403, 409, 422])
async def test_refusals_are_not_retried_or_reflected(tmp_path: Path, status: int) -> None:
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(status, headers={"Location": "https://other.invalid/"}, text="server-secret-value")

    async with CollectorClient("https://api.example.com", TOKEN, transport=httpx.MockTransport(handler), sleep=no_sleep) as client:
        with pytest.raises(CollectorError) as error:
            await client.send_batch(prepare_input(input_file(tmp_path)).batches[0])
    assert len(requests) == 1 and error.value.status == status
    assert "server-secret-value" not in str(error.value) and TOKEN not in str(error.value)


async def test_long_retry_after_defers_instead_of_retrying_earlier_than_requested(tmp_path: Path) -> None:
    requests = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(503, headers={"Retry-After": "60"})

    async with CollectorClient("https://api.example.com", TOKEN, transport=httpx.MockTransport(handler), sleep=no_sleep) as client:
        with pytest.raises(CollectorError, match="longer wait") as error:
            await client.send_batch(prepare_input(input_file(tmp_path)).batches[0])
    assert error.value.temporary and len(requests) == 1


async def test_complete_checkpoint_resumes_with_a_rotated_token_without_reposting(tmp_path: Path) -> None:
    prepared, checkpoint = prepare_input(input_file(tmp_path, 101)), tmp_path / "progress.json"
    posted: list[bytes] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "GET":
            assert request.url.path == "/api/v1/telemetry/identity"
            return httpx.Response(200, json=IDENTITY)
        posted.append(request.content)
        return receipt(request)

    for token in (TOKEN, "rotated-opaque-credential"):
        async with CollectorClient("https://api.example.com", token, transport=httpx.MockTransport(handler)) as client:
            state = await deliver(prepared, client, checkpoint, interval_seconds=0)
    assert state.next_batch == len(prepared.batches) and state.accepted == 101
    assert len(posted) == len(prepared.batches)
    saved = checkpoint.read_text()
    assert TOKEN not in saved and "rotated-opaque" not in saved and "private-reference" not in saved
    assert not checkpoint.with_name(checkpoint.name + ".lock").exists()


@pytest.mark.parametrize("fault", ["input", "target", "organization", "collector"])
async def test_checkpoint_refuses_changed_input_target_or_verified_identity(tmp_path: Path, fault: str) -> None:
    path, checkpoint = input_file(tmp_path), tmp_path / "progress.json"
    prepared = prepare_input(path)

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=IDENTITY) if request.method == "GET" else receipt(request)

    async with CollectorClient("https://api.example.com", TOKEN, transport=httpx.MockTransport(handler)) as client:
        state = await deliver(prepared, client, checkpoint, interval_seconds=0)
    identity = state.identity
    target = "https://api.example.com"
    if fault == "input":
        prepared = prepare_input(input_file(tmp_path))
    elif fault == "target":
        target = "https://another.example.com"
    elif fault == "organization":
        identity = CollectorIdentity(**{**IDENTITY, "organization_id": "foreign"})
    else:
        identity = CollectorIdentity(**{**IDENTITY, "collector_id": "b" * 64})
    old = checkpoint.read_bytes()
    with pytest.raises(CollectorError, match="does not match"):
        load_checkpoint(checkpoint, prepared, target, identity)
    assert checkpoint.read_bytes() == old


async def test_ambiguous_success_and_atomic_checkpoint_failure_do_not_advance_cursor(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    prepared, checkpoint = prepare_input(input_file(tmp_path)), tmp_path / "progress.json"
    posted = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal posted
        if request.method == "GET":
            return httpx.Response(200, json=IDENTITY)
        posted += 1
        return receipt(request)

    real_replace = os.replace
    calls = 0

    def fail_after_confirmation(source: str | Path, destination: str | Path) -> None:
        nonlocal calls
        calls += 1
        if calls == 2:
            raise OSError("do-not-print-this-file-system-value")
        real_replace(source, destination)

    monkeypatch.setattr(os, "replace", fail_after_confirmation)
    async with CollectorClient("https://api.example.com", TOKEN, transport=httpx.MockTransport(handler)) as client:
        with pytest.raises(CollectorError, match="could not be persisted") as error:
            await deliver(prepared, client, checkpoint, interval_seconds=0)
    assert posted == 1 and json.loads(checkpoint.read_text())["next_batch"] == 0
    assert "do-not-print-this" not in str(error.value)


async def test_incomplete_receipt_is_never_checkpointed(tmp_path: Path) -> None:
    checkpoint = tmp_path / "progress.json"

    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "GET":
            return httpx.Response(200, json=IDENTITY)
        return httpx.Response(202, json={"accepted": 0, "duplicates": 0, "detections_created": 0, "incidents_created": 0, "incident_ids": []})

    async with CollectorClient("https://api.example.com", TOKEN, transport=httpx.MockTransport(handler)) as client:
        with pytest.raises(CollectorError, match="complete receipt"):
            await deliver(prepare_input(input_file(tmp_path)), client, checkpoint, interval_seconds=0)
    assert json.loads(checkpoint.read_text())["next_batch"] == 0


def test_lock_refuses_concurrent_delivery_without_overwriting_state(tmp_path: Path) -> None:
    checkpoint = tmp_path / "progress.json"
    with checkpoint_lock(checkpoint), pytest.raises(CollectorError, match="locked"), checkpoint_lock(checkpoint):
        raise AssertionError("Concurrent lock was granted")
    assert not checkpoint.with_name(checkpoint.name + ".lock").exists()


@pytest.mark.parametrize("fault", ["cursor", "identity"])
def test_checkpoint_rejects_ambiguous_json_without_overwriting_confirmed_state(tmp_path: Path, fault: str) -> None:
    prepared = prepare_input(input_file(tmp_path))
    checkpoint = tmp_path / "progress.json"
    identity = CollectorIdentity(**IDENTITY)
    state = load_checkpoint(checkpoint, prepared, "https://api.example.com", identity)
    encoded = state.model_dump_json()
    if fault == "cursor":
        encoded = encoded.replace('"next_batch":0', '"next_batch":1,"next_batch":0')
    else:
        encoded = encoded.replace('"organization_id":"acme"', '"organization_id":"foreign","organization_id":"acme"')
    checkpoint.write_text(encoded, encoding="utf-8")
    original = checkpoint.read_bytes()
    with pytest.raises(CollectorError, match="invalid; it was not overwritten"):
        load_checkpoint(checkpoint, prepared, "https://api.example.com", identity)
    assert checkpoint.read_bytes() == original


async def test_run_timeout_leaves_confirmed_cursor_and_releases_lock(tmp_path: Path) -> None:
    checkpoint = tmp_path / "progress.json"

    async def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "GET":
            return httpx.Response(200, json=IDENTITY)
        await asyncio.sleep(1)
        return receipt(request)

    async with CollectorClient("https://api.example.com", TOKEN, transport=httpx.MockTransport(handler)) as client:
        with pytest.raises(CollectorError, match="Run budget exhausted"):
            await deliver(prepare_input(input_file(tmp_path)), client, checkpoint, interval_seconds=0, run_seconds=0.05)
    assert json.loads(checkpoint.read_text())["next_batch"] == 0
    assert not checkpoint.with_name(checkpoint.name + ".lock").exists()


def test_cli_is_validate_only_and_does_not_print_input_or_credentials(tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ART_COLLECTOR_TOKEN", TOKEN)
    assert main([str(input_file(tmp_path)), "--api", "https://api.example.com"]) == 0
    captured = capsys.readouterr()
    assert json.loads(captured.out)["mode"] == "validate-only"
    assert TOKEN not in captured.out + captured.err and "private-reference" not in captured.out


def test_cli_never_echoes_accidentally_pasted_token_arguments(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit):
        main(["missing.json", "--token", "never-print-accidental-credential"])
    captured = capsys.readouterr()
    assert "never-print-accidental" not in captured.out + captured.err


@pytest.mark.parametrize("fault", ["length", "stream", "compression", "duplicate-field", "nonfinite", "boolean"])
async def test_untrusted_success_response_cannot_advance_checkpoint(tmp_path: Path, fault: str) -> None:
    checkpoint = tmp_path / "progress.json"

    class HugeStream(httpx.AsyncByteStream):
        async def __aiter__(self):  # type: ignore[no-untyped-def]
            yield b"x" * 65_000
            yield b"x" * 1000

    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "GET":
            return httpx.Response(200, json=IDENTITY)
        if fault == "length":
            return httpx.Response(202, headers={"content-type": "application/json", "content-length": "999999"})
        if fault == "stream":
            return httpx.Response(202, headers={"content-type": "application/json"}, stream=HugeStream())
        if fault == "compression":
            return httpx.Response(202, headers={"content-type": "application/json", "content-encoding": "custom"}, content=b"secret-response")
        if fault == "duplicate-field":
            return httpx.Response(202, headers={"content-type": "application/json"}, content=b'{"accepted":0,"accepted":1}')
        if fault == "nonfinite":
            return httpx.Response(202, headers={"content-type": "application/json"}, content=b'{"accepted":NaN}')
        return httpx.Response(202, json={"accepted": True, "duplicates": 0, "detections_created": 0, "incidents_created": 0, "incident_ids": []})

    async with CollectorClient("https://api.example.com", TOKEN, transport=httpx.MockTransport(handler)) as client:
        with pytest.raises(CollectorError) as error:
            await deliver(prepare_input(input_file(tmp_path)), client, checkpoint, interval_seconds=0)
    assert error.value.temporary and "secret-response" not in str(error.value)
    assert json.loads(checkpoint.read_text())["next_batch"] == 0


@pytest.mark.parametrize("alias", ["input", "ca-bundle"])
def test_cli_refuses_input_checkpoint_alias_before_network(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], alias: str) -> None:
    path = input_file(tmp_path)
    original = path.read_bytes()
    monkeypatch.setenv("ART_COLLECTOR_TOKEN", TOKEN)
    checkpoint = path if alias == "input" else tmp_path / "ca.pem"
    additional = [] if alias == "input" else ["--ca-file", str(checkpoint)]
    assert main([str(path), "--send", "--api", "https://api.example.com", "--checkpoint", str(checkpoint), *additional]) == 2
    assert "separate files" in capsys.readouterr().err and path.read_bytes() == original
