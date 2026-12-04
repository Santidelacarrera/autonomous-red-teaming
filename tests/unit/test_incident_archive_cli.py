"""Portable archive integrity validation rejects corruption and wrong context."""
import hashlib
import json
import subprocess
import sys
from pathlib import Path
from uuid import uuid4

import pytest


@pytest.mark.parametrize("fault", [None, "changed-content", "organization", "incident", "missing-digest"])
def test_archive_verifier_cli(tmp_path: Path, fault: str | None) -> None:
    identifier = str(uuid4())
    content = json.dumps({"schema_version": "1.0", "organization_id": "acme", "incident": {"incident_id": identifier}})
    archive = {"format": "art-security-incident-v1", "encoding": "utf-8", "sha256": hashlib.sha256(content.encode()).hexdigest(), "content": content}
    if fault == "changed-content":
        archive["content"] += " "
    if fault == "missing-digest":
        archive.pop("sha256")
    path = tmp_path / "incident.json"
    path.write_text(json.dumps(archive), encoding="utf-8")
    result = subprocess.run([sys.executable, "scripts/verify_incident_archive.py", str(path), "--organization", "foreign" if fault == "organization" else "acme", "--incident", str(uuid4()) if fault == "incident" else identifier], capture_output=True, text=True, check=False)
    assert result.returncode == int(fault is not None)
    if fault is None:
        assert json.loads(result.stdout)["sha256"] == archive["sha256"]
        assert "source authenticity" in result.stdout
    else:
        assert not result.stdout and "validation failed" in result.stderr
