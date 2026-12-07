"""Exclusive local delivery checkpoints; confirmed receipts advance an atomic cursor."""

from __future__ import annotations

import asyncio
import json
import math
import os
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from time import monotonic
from typing import Literal, Never

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from art_sim.collector.client import CollectorClient, CollectorError, CollectorIdentity
from art_sim.collector.input import PreparedInput

MAX_CHECKPOINT_BYTES = 16_384


class DeliveryCheckpoint(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    format: Literal["art-collector-checkpoint-v1"] = "art-collector-checkpoint-v1"
    source_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    manifest_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    target: str = Field(min_length=1, max_length=2048)
    identity: CollectorIdentity
    next_batch: int = Field(strict=True, ge=0, le=10_000)
    accepted: int = Field(strict=True, ge=0, le=10_000)
    duplicates: int = Field(strict=True, ge=0, le=10_000)


def _regular_checkpoint(path: Path) -> None:
    if path.is_symlink() or path.exists() and not path.is_file():
        raise CollectorError("Checkpoint must be a regular local file")


@contextmanager
def checkpoint_lock(path: Path) -> Iterator[None]:
    """Refuse concurrent writers; never guess that an existing lock is stale."""
    _regular_checkpoint(path)
    lock = path.with_name(path.name + ".lock")
    try:
        descriptor = os.open(lock, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    except FileExistsError as exc:
        raise CollectorError("Checkpoint is locked; confirm the other process has stopped before removing its lock") from exc
    except OSError as exc:
        raise CollectorError("Checkpoint lock could not be created") from exc
    info = os.fstat(descriptor)
    try:
        os.write(descriptor, json.dumps({"pid": os.getpid(), "format": "art-collector-lock-v1"}).encode("utf-8"))
        os.fsync(descriptor)
        yield
    finally:
        os.close(descriptor)
        # Do not delete a lock another actor replaced. The directory must be operator-owned.
        try:
            current = lock.lstat()
            if current.st_dev == info.st_dev and current.st_ino == info.st_ino:
                lock.unlink()
        except FileNotFoundError:
            pass


def write_checkpoint(path: Path, state: DeliveryCheckpoint) -> None:
    """Replace one small file; a failure leaves the previous confirmed cursor usable."""
    _regular_checkpoint(path)
    temporary: Path | None = None
    try:
        descriptor, name = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
        temporary = Path(name)
        with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as stream:
            stream.write(state.model_dump_json() + "\n")
            stream.flush()
            os.fsync(stream.fileno())
        _regular_checkpoint(path)
        os.replace(temporary, path)
        temporary = None
    except OSError as exc:
        raise CollectorError("Checkpoint could not be persisted; replay the last unconfirmed batch", temporary=True) from exc
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate checkpoint field")
        result[key] = value
    return result


def _nonfinite(_: str) -> Never:
    raise ValueError("Nonfinite checkpoint number")


def load_checkpoint(path: Path, prepared: PreparedInput, target: str, identity: CollectorIdentity) -> DeliveryCheckpoint:
    _regular_checkpoint(path)
    if not path.exists():
        return DeliveryCheckpoint(source_sha256=prepared.source_sha256, manifest_sha256=prepared.manifest_sha256,
                                  target=target, identity=identity, next_batch=0, accepted=0, duplicates=0)
    try:
        with path.open("rb") as stream:
            encoded = stream.read(MAX_CHECKPOINT_BYTES + 1)
        if len(encoded) > MAX_CHECKPOINT_BYTES:
            raise ValueError("Checkpoint byte budget exceeded")
        parsed = json.loads(encoded.decode("utf-8"), object_pairs_hook=_unique_object, parse_constant=_nonfinite)
        state = DeliveryCheckpoint.model_validate(parsed)
    except (OSError, ValueError, RecursionError, ValidationError) as exc:
        raise CollectorError("Checkpoint is unavailable or invalid; it was not overwritten") from exc
    if (
        state.source_sha256 != prepared.source_sha256 or state.manifest_sha256 != prepared.manifest_sha256
        or state.target != target or state.identity != identity or state.next_batch > len(prepared.batches)
        or state.accepted + state.duplicates != sum(len(batch.events) for batch in prepared.batches[:state.next_batch])
    ):
        raise CollectorError("Checkpoint does not match this input, API or verified collector identity")
    return state


async def deliver(
    prepared: PreparedInput, client: CollectorClient, checkpoint: Path, *,
    run_seconds: float = 900, interval_seconds: float = 2.1,
) -> DeliveryCheckpoint:
    """Resume only under the same server-attested principal; token rotation is safe.

    A local checkpoint is operator-owned state, not a signed server assertion. Replaying
    the input with a new checkpoint is always safer than editing a cursor manually.
    """
    if isinstance(run_seconds, bool) or not math.isfinite(run_seconds) or not 0 < run_seconds <= 3600:
        raise CollectorError("Run budget must be greater than zero and at most 3600 seconds")
    if isinstance(interval_seconds, bool) or not math.isfinite(interval_seconds) or not 0 <= interval_seconds <= 60:
        raise CollectorError("Delivery interval must be between zero and 60 seconds")
    try:
        with checkpoint_lock(checkpoint):
            async with asyncio.timeout(run_seconds):
                identity = await client.identity()
                state = load_checkpoint(checkpoint, prepared, client.origin, identity)
                write_checkpoint(checkpoint, state)
                next_send = monotonic()
                for index in range(state.next_batch, len(prepared.batches)):
                    await asyncio.sleep(max(0, next_send - monotonic()))
                    next_send = monotonic() + interval_seconds
                    receipt = await client.send_batch(prepared.batches[index])
                    state = DeliveryCheckpoint(
                        source_sha256=state.source_sha256, manifest_sha256=state.manifest_sha256,
                        target=state.target, identity=state.identity, next_batch=index + 1,
                        accepted=state.accepted + receipt.accepted, duplicates=state.duplicates + receipt.duplicates,
                    )
                    write_checkpoint(checkpoint, state)
                return state
    except TimeoutError as exc:
        raise CollectorError("Run budget exhausted; resume the same input and checkpoint to replay unconfirmed work", temporary=True) from exc
