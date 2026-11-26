"""Scheduled download of the official MITRE ATT&CK Enterprise bundle, validated before publication.

Only the official ``mitre-attack/attack-stix-data`` repository is contacted, over HTTPS, with
allow-listed redirects and a hard size cap. The bundle is parsed with the strict parser the API
trusts; only then is the compact normalized catalog atomically published, so readers see the
previous good release or the new good one, never a partial file. ATT&CK ships a few releases a year:
run this monthly, not hourly.
"""

from __future__ import annotations

import os
import tempfile
from dataclasses import dataclass
from pathlib import Path

import httpx

from art_sim.intel.attack_catalog import (
    MAX_BUNDLE_BYTES,
    NORMALIZED_FILENAME,
    AttackCatalogError,
    parse_attack_stix,
)
from art_sim.inventory.fetch import FetchError, download

ATTACK_URL = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json"
ATTACK_HOSTS = frozenset({"raw.githubusercontent.com"})


@dataclass(frozen=True, slots=True)
class AttackFetchResult:
    version: str
    techniques: int
    source_sha256: str
    bytes_downloaded: int
    path: Path


def fetch_attack_catalog(
    directory: Path, *, client: httpx.Client | None = None, url: str = ATTACK_URL, allowed_hosts: frozenset[str] = ATTACK_HOSTS
) -> AttackFetchResult:
    """Download, validate and atomically publish the catalog; raises :class:`FetchError` and keeps the old file."""
    own = client is None
    http = client or httpx.Client(timeout=httpx.Timeout(30.0, read=180.0), headers={"User-Agent": "art-sim-attack-fetch/1"})
    try:
        data = download(http, url, allowed_hosts=allowed_hosts, max_bytes=MAX_BUNDLE_BYTES)
    finally:
        if own:
            http.close()
    try:
        catalog = parse_attack_stix(data, source_url=url)
    except AttackCatalogError as exc:
        raise FetchError(f"ATT&CK bundle rejected: {exc}") from exc
    directory.mkdir(parents=True, exist_ok=True)
    handle, tmp_name = tempfile.mkstemp(dir=directory, prefix=f".{NORMALIZED_FILENAME}.", suffix=".tmp")
    tmp = Path(tmp_name)
    try:
        with os.fdopen(handle, "wb") as out:
            out.write(catalog.model_dump_json().encode("utf-8"))
            out.flush()
            os.fsync(out.fileno())
        tmp.chmod(0o644)
        os.replace(tmp, directory / NORMALIZED_FILENAME)
    finally:
        tmp.unlink(missing_ok=True)
    return AttackFetchResult(catalog.version, len(catalog.techniques), catalog.source_sha256, len(data), directory / NORMALIZED_FILENAME)
