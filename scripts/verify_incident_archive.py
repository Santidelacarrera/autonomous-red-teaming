"""Check an exported case's byte integrity; this does not authenticate its source."""
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import re
import sys
from pathlib import Path
from uuid import UUID

MAX_ARCHIVE_BYTES = 20 * 1024 * 1024
MAX_CONTENT_BYTES = 8 * 1024 * 1024


def _nonfinite(value: str) -> None:
    raise ValueError("Nonfinite JSON numbers are not accepted")


def verify(path: Path, organization: str | None = None, incident_id: UUID | None = None) -> dict[str, str]:
    with path.open("rb") as stream:
        encoded = stream.read(MAX_ARCHIVE_BYTES + 1)
    if len(encoded) > MAX_ARCHIVE_BYTES:
        raise ValueError("Archive byte budget exceeded")
    archive = json.loads(encoded.decode("utf-8-sig"), parse_constant=_nonfinite)
    if not isinstance(archive, dict) or set(archive) != {"format", "encoding", "sha256", "content"}:
        raise ValueError("Unsupported archive envelope")
    if archive["format"] != "art-security-incident-v1" or archive["encoding"] != "utf-8":
        raise ValueError("Unsupported archive format")
    content, expected = archive["content"], archive["sha256"]
    if not isinstance(content, str) or not isinstance(expected, str) or not re.fullmatch("[a-f0-9]{64}", expected):
        raise ValueError("Invalid archive fields")
    content_bytes = content.encode("utf-8")
    if len(content_bytes) > MAX_CONTENT_BYTES or not hmac.compare_digest(hashlib.sha256(content_bytes).hexdigest(), expected):
        raise ValueError("Archive digest mismatch")
    payload = json.loads(content, parse_constant=_nonfinite)
    if not isinstance(payload, dict) or payload.get("schema_version") != "1.0":
        raise ValueError("Unsupported evidence schema")
    tenant = payload["organization_id"]
    identifier = UUID(payload["incident"]["incident_id"])
    if not isinstance(tenant, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", tenant):
        raise ValueError("Invalid organization")
    if organization is not None and tenant != organization or incident_id is not None and identifier != incident_id:
        raise ValueError("Archive does not match the expected organization or incident")
    return {"sha256": expected, "organization_id": tenant, "incident_id": str(identifier),
            "qualification": "Byte integrity checked; source authenticity and independent security verification are not established."}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("--organization")
    parser.add_argument("--incident", type=UUID)
    arguments = parser.parse_args()
    try:
        result = verify(arguments.archive, arguments.organization, arguments.incident)
    except (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError):
        print("Archive integrity or structure validation failed.", file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
