"""AGT-05: CISA's Known Exploited Vulnerabilities list, downloaded without the internet here."""

import asyncio
import json
from datetime import UTC, datetime

import httpx
import pytest

from agent.advisories import AdvisoryError, KevClient, KevStore
from agent.advisories.kev_client import KEV_URL

CATALOG = {
    "title": "CISA Catalog of Known Exploited Vulnerabilities",
    "catalogVersion": "2026.12.19",
    "vulnerabilities": [
        {"cveID": "CVE-2021-44228", "vendorProject": "Apache", "product": "Log4j2"},
        {"cveID": "CVE-2024-3094", "vendorProject": "XZ", "product": "XZ Utils"},
        {"cveID": "not a CVE <script>", "vendorProject": "?"},
    ],
}


def transport(response, seen=None):
    def answer(request):
        if seen is not None:
            seen.append(request)
        return response

    return httpx.MockTransport(answer)


def test_the_list_is_the_cve_ids_of_the_catalog():
    seen = []
    ids = asyncio.run(KevClient(transport(httpx.Response(200, json=CATALOG), seen)).fetch())
    assert ids == frozenset({"CVE-2021-44228", "CVE-2024-3094"}), "anything else is left out"
    [request] = seen
    assert str(request.url) == KEV_URL
    assert (request.method, request.content, request.url.query) == ("GET", b"", b"")


@pytest.mark.parametrize(
    "response",
    [
        httpx.Response(500),
        httpx.Response(200, text="<html>"),
        httpx.Response(200, json={"vulnerabilities": "none"}),
        httpx.Response(200, json={"title": "no list"}),
        httpx.Response(200, json={"vulnerabilities": []}),
    ],
    ids=["server error", "not json", "not a list", "no list", "empty"],
)
def test_a_list_that_cannot_be_read_is_an_advisory_error(response):
    with pytest.raises(AdvisoryError, match="KEV"):
        asyncio.run(KevClient(transport(response)).fetch())


def test_a_failed_download_names_only_the_error_type():
    def refuse(request):
        raise httpx.ConnectError("proxy.internal:3128 refused, token=secret-value")

    with pytest.raises(AdvisoryError) as raised:
        asyncio.run(KevClient(httpx.MockTransport(refuse)).fetch())
    assert "ConnectError" in str(raised.value)
    assert "secret-value" not in str(raised.value)
    assert raised.value.__cause__ is None


def test_the_list_is_kept_with_when_it_was_downloaded(tmp_path):
    store = KevStore(tmp_path / "data" / "kev.json")
    assert store.load() is None
    at = datetime(2026, 12, 20, 3, 0, tzinfo=UTC)
    store.save(frozenset({"CVE-2024-3094", "CVE-2021-44228"}), at)
    assert store.load() == (frozenset({"CVE-2021-44228", "CVE-2024-3094"}), at)
    assert json.loads(store.path.read_text())["ids"] == ["CVE-2021-44228", "CVE-2024-3094"]
    assert [path.name for path in store.path.parent.iterdir()] == ["kev.json"]


def test_a_kept_list_that_cannot_be_read_is_none(tmp_path):
    store = KevStore(tmp_path / "kev.json")
    store.path.write_text("{broken")
    assert store.load() is None


def test_a_list_too_large_to_hold_is_not_read(monkeypatch):
    """SEC-06"""
    monkeypatch.setattr("agent.advisories.kev_client.MOST_BYTES", 100)
    with pytest.raises(AdvisoryError, match="larger than"):
        asyncio.run(KevClient(transport(httpx.Response(200, json=CATALOG))).fetch())
