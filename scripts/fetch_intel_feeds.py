"""Download the CISA KEV and FIRST EPSS feeds into ART_INTEL_DIR (default /app/var/intel).

Run it on a schedule (Kubernetes CronJob, the compose ``intel-fetch`` service, cron). Each feed is
validated with the platform's strict parsers before it atomically replaces the previous file, so a
broken or hostile download never reaches the API. Exit code 0 = both feeds fresh, 1 = at least one
failed (the previous good file is kept).
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

from art_sim.inventory.fetch import FetchError, fetch_all


def main() -> int:
    directory = Path(os.getenv("ART_INTEL_DIR", "/app/var/intel"))
    try:
        results = fetch_all(directory)
    except FetchError as exc:
        print(f"intel fetch failed: {exc}", file=sys.stderr)
        return 1
    for result in results:
        print(f"{result.name}: {result.entries} entries, published {result.published}, {result.bytes_written} bytes -> {result.path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
