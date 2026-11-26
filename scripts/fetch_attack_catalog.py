"""Download the official MITRE ATT&CK Enterprise catalog into ART_INTEL_DIR (default /app/var/intel).

Run monthly (Kubernetes CronJob, compose one-off, cron). The bundle is validated with the platform's
strict parser before the compact, versioned catalog atomically replaces the previous one. Exit code
0 = fresh catalog published, 1 = failed (the previous good catalog is kept).
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

from art_sim.intel.attack_fetch import fetch_attack_catalog
from art_sim.inventory.fetch import FetchError


def main() -> int:
    directory = Path(os.getenv("ART_INTEL_DIR", "/app/var/intel"))
    try:
        result = fetch_attack_catalog(directory)
    except FetchError as exc:
        print(f"ATT&CK fetch failed: {exc}", file=sys.stderr)
        return 1
    print(
        f"ATT&CK Enterprise v{result.version}: {result.techniques} techniques, "
        f"source sha256 {result.source_sha256[:16]}, {result.bytes_downloaded} bytes -> {result.path}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
