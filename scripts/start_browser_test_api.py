"""Start a fresh development API solely for the real-browser acceptance fixture.

No external URL or database is accepted. All app settings from the caller are discarded;
the fixture binds loopback and stores disposable SQLite state in its owned run directory.
"""
from __future__ import annotations

import os
import sys
from pathlib import Path
from uuid import UUID

import uvicorn

ROOT = Path(__file__).resolve().parents[1]


def main() -> None:
    port = int(os.environ["ART_BROWSER_API_PORT"])
    state = Path(os.environ["ART_BROWSER_STATE_DIR"])
    resolved = state.resolve(strict=True)
    allowed = (ROOT / "var" / "browser-acceptance").resolve(strict=True)
    UUID(resolved.name)
    if not 1024 <= port <= 65535 or state.is_symlink() or resolved.parent != allowed:
        raise ValueError("Browser fixture requires its own isolated state directory and port")
    for name in tuple(os.environ):
        if name.startswith("ART_"):
            del os.environ[name]
    os.environ.update({
        "ART_ENV": "development", "ART_AUTH_MODE": "development",
        "ART_SIM_OPERATIONAL_DB": str(resolved / "operations.sqlite3"),
        "ART_INTEL_DIR": str(resolved / "unconfigured-intelligence"),
        "ART_AUTH_REQUESTS_PER_MINUTE": "1000", "ART_USER_REQUESTS_PER_MINUTE": "10000",
        "ART_ADMIN_REQUESTS_PER_MINUTE": "1000",
    })
    sys.path.insert(0, str(ROOT / "src"))
    uvicorn.run("art_sim.api.main:app", host="127.0.0.1", port=port, log_level="warning", access_log=False)


if __name__ == "__main__":
    main()
