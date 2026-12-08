"""Private operator-owned destination allowlist, not tenant-provided URL configuration."""
from __future__ import annotations

import json
import os
import stat
from pathlib import Path
from typing import Never

from pydantic import BaseModel, ConfigDict, Field

from art_sim.automation.models import Destination
from art_sim.domain.exceptions import ConfigurationError


class _Configuration(BaseModel):
    model_config = ConfigDict(extra="forbid")
    destinations: tuple[Destination, ...] = Field(max_length=100)


def _unique(pairs: list[tuple[str, object]]) -> dict[str, object]:
    value: dict[str, object] = {}
    for key, item in pairs:
        if key in value:
            raise ValueError("Duplicate destination field")
        value[key] = item
    return value


def _nonfinite(_: str) -> Never:
    raise ValueError("Nonfinite destination configuration")


def destinations_from_environment() -> tuple[Destination, ...]:
    name = os.getenv("ART_NOTIFICATION_DESTINATIONS_PATH")
    if not name:
        return ()
    try:
        path = Path(name).absolute()
        for item in (path, *path.parents):
            info = item.lstat()
            if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
                raise ValueError("Destination configuration must not follow links")
        with path.open("rb") as stream:
            if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                raise ValueError("Destination configuration must be a regular file")
            raw = stream.read(65537)
        if len(raw) > 65536:
            raise ValueError("Destination configuration byte budget exceeded")
        result = _Configuration.model_validate(json.loads(raw.decode("utf-8"), object_pairs_hook=_unique, parse_constant=_nonfinite)).destinations
        if len({x.destination_id for x in result}) != len(result):
            raise ValueError("Duplicate destination identifier")
        return result
    except Exception:  # noqa: BLE001 - diagnostics must not reflect URLs, paths, organizations or secrets
        raise ConfigurationError("Notification destination configuration is invalid") from None
