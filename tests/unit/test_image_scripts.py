"""Every script a deployment manifest runs must be baked into the image (a missing one only fails at run time)."""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
SCRIPT = re.compile(r"scripts/([A-Za-z0-9_]+\.py)")


def _shipped() -> set[str]:
    copies = re.findall(r"^COPY\s+(.+?)\s+\./scripts/\s*$", (ROOT / "Dockerfile").read_text(encoding="utf-8"), re.MULTILINE)
    return {name for line in copies for name in SCRIPT.findall(line)}


def _referenced() -> dict[str, set[str]]:
    found: dict[str, set[str]] = {}
    manifests = [ROOT / "docker-compose.prod.yml", *sorted((ROOT / "deploy" / "helm" / "art-sim" / "templates").glob("*.yaml"))]
    for path in manifests:
        for name in SCRIPT.findall(path.read_text(encoding="utf-8")):
            found.setdefault(name, set()).add(path.name)
    return found


def test_every_script_run_by_compose_or_helm_ships_in_the_image() -> None:
    shipped, referenced = _shipped(), _referenced()
    assert referenced, "expected the manifests to reference scripts"
    missing = {name: sorted(where) for name, where in referenced.items() if name not in shipped}
    assert not missing, f"scripts referenced by manifests but not copied into the image: {missing}"
    assert "fetch_attack_catalog.py" in referenced and "fetch_attack_catalog.py" in shipped
