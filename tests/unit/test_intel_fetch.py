"""Feed downloader: allow-listed HTTPS only, bounded, validated, and atomic."""

from __future__ import annotations

import gzip
import json
from pathlib import Path

import httpx
import pytest

from art_sim.intel.feeds import MIN_EPSS_ENTRIES, MIN_KEV_ENTRIES
from art_sim.inventory import FileIntelSource
from art_sim.inventory import fetch as fetch_module
from art_sim.inventory.fetch import EPSS_URL, KEV_URL, FetchError, fetch_all

KEV_BODY = json.dumps(
    {
        "dateReleased": "2026-11-10T00:00:00.000Z",
        "vulnerabilities": [{"cveID": "CVE-2021-44228", "dateAdded": "2021-12-10", "knownRansomwareCampaignUse": "Known"}],
    }
).encode()
EPSS_BODY = gzip.compress(b"#model_version:v2025,score_date:2026-11-10\ncve,epss,percentile\nCVE-2021-44228,0.97,0.99\n")


@pytest.fixture(autouse=True)
def _tiny_floors(monkeypatch: pytest.MonkeyPatch) -> None:
    """The fixtures are one-row feeds; the floor itself is exercised in the dedicated test below."""
    monkeypatch.setattr(fetch_module, "MIN_KEV_ENTRIES", 1)
    monkeypatch.setattr(fetch_module, "MIN_EPSS_ENTRIES", 1)


def _client(routes: dict[str, httpx.Response], seen: list[str] | None = None) -> httpx.Client:
    def handler(request: httpx.Request) -> httpx.Response:
        if seen is not None:
            seen.append(str(request.url))
        return routes.get(str(request.url), httpx.Response(404))

    return httpx.Client(transport=httpx.MockTransport(handler))


def _ok() -> dict[str, httpx.Response]:
    return {KEV_URL: httpx.Response(200, content=KEV_BODY), EPSS_URL: httpx.Response(200, content=EPSS_BODY)}


def test_downloads_validates_and_publishes_both_feeds(tmp_path: Path) -> None:
    results = fetch_all(tmp_path, client=_client(_ok()))
    assert {r.name: r.entries for r in results} == {"kev": 1, "epss": 1}
    snap = FileIntelSource(tmp_path / "kev.json", tmp_path / "epss.csv.gz").snapshot()
    assert snap is not None and "CVE-2021-44228" in snap.kev and snap.epss["CVE-2021-44228"].score == pytest.approx(0.97)
    assert not list(tmp_path.glob(".*.tmp"))  # no temp files left behind


def test_redirect_within_the_allow_list_is_followed(tmp_path: Path) -> None:
    routes = _ok()
    target = "https://epss.empiricalsecurity.com/epss_scores-2026-11-10.csv.gz"
    routes[EPSS_URL] = httpx.Response(301, headers={"location": target})
    routes[target] = httpx.Response(200, content=EPSS_BODY)
    assert {r.name for r in fetch_all(tmp_path, client=_client(routes))} == {"kev", "epss"}


@pytest.mark.parametrize(
    "location",
    [
        "https://evil.example.com/epss.csv.gz",
        "http://epss.empiricalsecurity.com/epss.csv.gz",  # downgrade to plain HTTP
        "https://user:pw@epss.empiricalsecurity.com/epss.csv.gz",  # credentials in the URL
        "https://169.254.169.254/latest/meta-data/",  # metadata endpoint
        "file:///etc/passwd",
    ],
)
def test_redirects_off_the_allow_list_are_refused(tmp_path: Path, location: str) -> None:
    routes = _ok()
    routes[EPSS_URL] = httpx.Response(302, headers={"location": location})
    seen: list[str] = []
    with pytest.raises(FetchError, match="allow-listed"):
        fetch_all(tmp_path, client=_client(routes, seen))
    assert location not in seen  # the forbidden URL was never requested


def test_redirect_loops_are_bounded(tmp_path: Path) -> None:
    routes = _ok()
    routes[KEV_URL] = httpx.Response(302, headers={"location": KEV_URL})
    with pytest.raises(FetchError, match="too many redirects"):
        fetch_all(tmp_path, client=_client(routes))


def test_a_bad_download_never_replaces_the_previous_good_feed(tmp_path: Path) -> None:
    fetch_all(tmp_path, client=_client(_ok()))
    good = (tmp_path / "kev.json").read_bytes()
    routes = _ok()
    routes[KEV_URL] = httpx.Response(200, content=b"<html>captive portal</html>")
    with pytest.raises(FetchError, match="kev.json rejected"):
        fetch_all(tmp_path, client=_client(routes))
    assert (tmp_path / "kev.json").read_bytes() == good
    assert not list(tmp_path.glob(".*.tmp"))


def test_invalid_epss_payloads_are_rejected(tmp_path: Path) -> None:
    for body in (b"not gzip at all", gzip.compress(b"cve,epss,percentile\nCVE-2024-0001,7,0.1\n")):
        routes = _ok()
        routes[EPSS_URL] = httpx.Response(200, content=body)
        with pytest.raises(FetchError, match="epss.csv.gz rejected"):
            fetch_all(tmp_path, client=_client(routes))


def test_http_errors_and_oversized_responses_are_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    routes = _ok()
    routes[KEV_URL] = httpx.Response(503)
    with pytest.raises(FetchError, match="503"):
        fetch_all(tmp_path, client=_client(routes))
    monkeypatch.setattr(fetch_module, "MAX_DOWNLOAD_BYTES", 100)
    with pytest.raises(FetchError, match="size bound"):
        fetch_all(tmp_path, client=_client(_ok()))
    chunked = _ok()
    chunked[KEV_URL] = httpx.Response(200, content=b"x" * 500)  # no usable content-length bound -> streamed cap
    with pytest.raises(FetchError, match="size bound"):
        fetch_all(tmp_path, client=_client(chunked))


def test_urls_with_other_hosts_cannot_be_configured(tmp_path: Path) -> None:
    with pytest.raises(FetchError, match="allow-listed"):
        fetch_all(tmp_path, client=_client({}), kev_url="https://example.com/kev.json")


def test_empty_or_below_floor_feeds_keep_the_last_good_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    fetch_all(tmp_path, client=_client(_ok()))
    good = {n: (tmp_path / n).read_bytes() for n in ("kev.json", "epss.csv.gz")}
    empty_kev = json.dumps({"dateReleased": "2026-11-10T00:00:00Z", "vulnerabilities": []}).encode()
    header_only = gzip.compress(b"cve,epss,percentile\n")
    # (feed URL, body, file, real floor that must reject it): the valid one-row fixtures are far below the real floors
    cases = (
        (KEV_URL, empty_kev, "kev.json", "MIN_KEV_ENTRIES", MIN_KEV_ENTRIES),
        (KEV_URL, KEV_BODY, "kev.json", "MIN_KEV_ENTRIES", MIN_KEV_ENTRIES),
        (EPSS_URL, header_only, "epss.csv.gz", "MIN_EPSS_ENTRIES", MIN_EPSS_ENTRIES),
        (EPSS_URL, EPSS_BODY, "epss.csv.gz", "MIN_EPSS_ENTRIES", MIN_EPSS_ENTRIES),
    )
    for url, body, name, floor_name, floor in cases:
        monkeypatch.setattr(fetch_module, floor_name, floor)
        routes = _ok()
        routes[url] = httpx.Response(200, content=body)
        with pytest.raises(FetchError, match=f"{name} rejected"):
            fetch_all(tmp_path, client=_client(routes))
        monkeypatch.setattr(fetch_module, floor_name, 1)
    assert {n: (tmp_path / n).read_bytes() for n in good} == good
