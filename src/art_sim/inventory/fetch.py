"""Scheduled download of the CISA KEV and FIRST EPSS feeds, with validation before publication.

This is the only place the platform reaches the public internet, and only to two allow-listed
hosts over HTTPS. A download is *never* published unless it parses with the same strict parsers
the API uses; the file is replaced atomically, so readers see either the previous good feed or the
new good feed, never a partial or malformed one. Failures keep the previous file and exit non-zero
so the CronJob / compose healthcheck surfaces them.
"""

from __future__ import annotations

import gzip
import io
import os
import tempfile
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

import httpx

from art_sim.intel.feeds import (
    MAX_FEED_BYTES,
    MIN_EPSS_ENTRIES,
    MIN_KEV_ENTRIES,
    FeedError,
    parse_epss_csv,
    parse_kev,
)

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
# The historical epss.cyentia.com URL answers 301 to this host.
EPSS_URL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
ALLOWED_HOSTS = frozenset({"www.cisa.gov", "epss.empiricalsecurity.com", "epss.cyentia.com"})
MAX_REDIRECTS = 3
MAX_DOWNLOAD_BYTES = MAX_FEED_BYTES  # compressed size can never exceed the decompressed bound


class FetchError(RuntimeError):
    """A feed could not be downloaded or did not validate; the previous file is untouched."""


@dataclass(frozen=True, slots=True)
class FeedResult:
    name: str
    path: Path
    entries: int
    published: str | None
    bytes_written: int


def _check_url(url: str, allowed_hosts: frozenset[str]) -> None:
    parts = urlsplit(url)
    if parts.scheme != "https" or parts.hostname not in allowed_hosts or parts.username or parts.password:
        raise FetchError("refusing a feed URL that is not HTTPS on an allow-listed host")


def download(
    client: httpx.Client, url: str, *, allowed_hosts: frozenset[str] | None = None, max_bytes: int | None = None
) -> bytes:
    """GET with manual, allow-listed redirects and a hard streaming size cap (feed defaults unless overridden)."""
    hosts = ALLOWED_HOSTS if allowed_hosts is None else allowed_hosts
    limit = MAX_DOWNLOAD_BYTES if max_bytes is None else max_bytes
    for _ in range(MAX_REDIRECTS + 1):
        _check_url(url, hosts)
        with client.stream("GET", url, follow_redirects=False) as response:
            if response.status_code in (301, 302, 303, 307, 308):
                location = response.headers.get("location")
                if not location:
                    raise FetchError("redirect without a location")
                url = str(httpx.URL(url).join(location))
                continue
            if response.status_code != 200:
                raise FetchError(f"unexpected HTTP status {response.status_code}")
            declared = response.headers.get("content-length")
            if declared is not None and declared.isdigit() and int(declared) > limit:
                raise FetchError("feed exceeds the size bound")
            chunks: list[bytes] = []
            total = 0
            for chunk in response.iter_bytes():
                total += len(chunk)
                if total > limit:
                    raise FetchError("feed exceeds the size bound")
                chunks.append(chunk)
            return b"".join(chunks)
    raise FetchError("too many redirects")


def _validate(data: bytes, kind: str) -> tuple[int, str | None]:
    """Parse ``data`` exactly as the API will read it; raises :class:`FeedError` when invalid."""
    if kind == "kev":
        entries, published = parse_kev(data)
        if len(entries) < MIN_KEV_ENTRIES:
            raise FeedError(f"KEV feed has {len(entries)} entries, below the floor of {MIN_KEV_ENTRIES}")
        return len(entries), None if published is None else published.isoformat()
    try:
        with gzip.GzipFile(fileobj=io.BytesIO(data)) as handle:
            raw = handle.read(MAX_FEED_BYTES + 1)
    except (OSError, EOFError) as exc:
        raise FeedError("EPSS download is not valid gzip") from exc
    if len(raw) > MAX_FEED_BYTES:
        raise FeedError("feed exceeds the size bound")
    scored, date_scored = parse_epss_csv(raw)
    if len(scored) < MIN_EPSS_ENTRIES:
        raise FeedError(f"EPSS feed has {len(scored)} rows, below the floor of {MIN_EPSS_ENTRIES}")
    return len(scored), None if date_scored is None else date_scored.isoformat()


def _publish(directory: Path, filename: str, data: bytes, kind: str) -> tuple[int, str | None]:
    """Validate, then atomically replace the file so readers never see a partial or bad feed."""
    try:
        entries, published = _validate(data, kind)
    except (FeedError, UnicodeDecodeError) as exc:
        raise FetchError(f"{filename} rejected: {type(exc).__name__}") from exc
    directory.mkdir(parents=True, exist_ok=True)
    handle, tmp_name = tempfile.mkstemp(dir=directory, prefix=f".{filename}.", suffix=".tmp")
    tmp = Path(tmp_name)
    try:
        with os.fdopen(handle, "wb") as out:
            out.write(data)
            out.flush()
            os.fsync(out.fileno())
        tmp.chmod(0o644)
        os.replace(tmp, directory / filename)
    finally:
        tmp.unlink(missing_ok=True)
    return entries, published


def fetch_all(
    directory: Path,
    *,
    client: httpx.Client | None = None,
    kev_url: str = KEV_URL,
    epss_url: str = EPSS_URL,
) -> list[FeedResult]:
    """Download, validate and publish both feeds. Raises :class:`FetchError` if either fails."""
    own = client is None
    http = client or httpx.Client(timeout=httpx.Timeout(30.0, read=120.0), headers={"User-Agent": "art-sim-intel-fetch/1"})
    results: list[FeedResult] = []
    try:
        for name, url, filename in (("kev", kev_url, "kev.json"), ("epss", epss_url, "epss.csv.gz")):
            data = download(http, url)
            entries, published = _publish(directory, filename, data, name)
            results.append(FeedResult(name, directory / filename, entries, published, len(data)))
    finally:
        if own:
            http.close()
    return results
