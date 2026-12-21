"""NVD's feed files, downloaded and kept to match what OSV does not cover (#108)."""

import asyncio
import gzip
import hashlib
import json
import sqlite3
from datetime import UTC, datetime, timedelta

import httpx
import pytest

from agent.advisories import (
    AdvisoryError,
    Cpe,
    NvdClient,
    NvdCpeMatch,
    NvdStore,
    NvdUpdater,
)
from agent.advisories.nvd_store import FORMAT

NOW = datetime(2026, 12, 21, 9, tzinfo=UTC)
NGINX = "cpe:2.3:a:nginx:nginx:*:*:*:*:*:*:*:*"
LINUX = "cpe:2.3:o:linux:linux_kernel:-:*:*:*:*:*:*:*"


def _cve(cve_id, modified="2026-01-01T00:00:00.000", criteria=NGINX, status="Analyzed", **extra):
    match = {"vulnerable": True, "criteria": criteria, "versionEndExcluding": "1.26.2"}
    match |= extra
    return {
        "cve": {
            "id": cve_id,
            "published": "2025-12-01T00:00:00.000",
            "lastModified": modified,
            "vulnStatus": status,
            "descriptions": [
                {"lang": "es", "value": "Desbordamiento"},
                {"lang": "en", "value": "A buffer overflow in nginx."},
            ],
            "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 9.8}}]},
            "configurations": [
                {"nodes": [{"operator": "OR", "negate": False, "cpeMatch": [match]}]}
            ],
        }
    }


def _feed(*cves):
    body = json.dumps({"format": "NVD_CVE", "version": "2.0", "vulnerabilities": list(cves)})
    raw = body.encode()
    meta = (
        "lastModifiedDate:2026-12-20T18:00:06-05:00\r\n"
        f"size:{len(raw)}\r\nzipSize:1\r\ngzSize:1\r\nsha256:{hashlib.sha256(raw).hexdigest().upper()}\r\n"
    )
    return meta, gzip.compress(raw)


class FakeNvd:
    """NVD's feed server: feeds by name, and the requests it was sent."""

    def __init__(self, **feeds):
        self.feeds = {name: _feed(*cves) for name, cves in feeds.items()}
        self.requests: list[str] = []

    def transport(self):
        def answer(request):
            self.requests.append(request.url.path)
            name = request.url.path.rsplit("/", 1)[-1]
            feed, _, kind = name.removeprefix("nvdcve-2.0-").partition(".")
            if feed not in self.feeds:
                return httpx.Response(404)
            meta, data = self.feeds[feed]
            return (
                httpx.Response(200, text=meta)
                if kind == "meta"
                else httpx.Response(200, content=data)
            )

        return httpx.MockTransport(answer)

    def set(self, feed, *cves):
        self.feeds[feed] = _feed(*cves)

    def downloads(self):
        return [path.rsplit("-", 1)[-1] for path in self.requests if path.endswith(".json.gz")]


def _years(**feeds):
    """Every year file from 2002 to NOW's year, empty unless given."""
    return {str(year): [] for year in range(2002, NOW.year + 1)} | feeds


@pytest.fixture
def store(tmp_path):
    return NvdStore(tmp_path / "nvd.db")


def _updater(nvd, store, now=NOW):
    return NvdUpdater(NvdClient(nvd.transport()), store, now=lambda: now)


def _update(nvd, store, now=NOW):
    return asyncio.run(_updater(nvd, store, now).update())


def test_first_update_downloads_every_year_and_the_changes(store):
    nvd = FakeNvd(**_years(**{"2024": [_cve("CVE-2024-0001")]}), modified=[_cve("CVE-2026-0002")])
    downloaded = _update(nvd, store)
    assert downloaded == [*map(str, range(2002, 2027)), "modified"]
    assert store.count() == 2
    [record] = store.find("nginx", "nginx")[:1]
    assert record.id == "CVE-2024-0001"
    assert record.description == "A buffer overflow in nginx."
    [configuration] = record.configurations
    [node] = configuration.nodes
    assert node.matches == (NvdCpeMatch(NGINX, True, end_excluding="1.26.2"),)
    assert store.state() == (NOW, FORMAT)


def test_an_update_during_another_waits_and_downloads_nothing_again(store):
    """Two scans can start on the first day: the files are 266MB, and one write locks the data."""
    nvd = FakeNvd(**_years(**{"2024": [_cve("CVE-2024-0001")]}), modified=[])
    updater = _updater(nvd, store)

    async def both():
        return await asyncio.gather(updater.update(), updater.update())

    first, second = asyncio.run(both())
    assert (len(first), second) == (26, [])
    assert len(nvd.downloads()) == 26


def test_requests_name_only_the_feed(store):
    nvd = FakeNvd(**_years(), modified=[])
    _update(nvd, store)
    assert {path.rsplit("/", 1)[0] for path in nvd.requests} == {"/feeds/json/cve/2.0"}
    assert all(p.rsplit("/", 1)[1].startswith("nvdcve-2.0-") for p in nvd.requests)


def test_later_updates_download_only_the_changes_and_skip_an_unchanged_file(store):
    nvd = FakeNvd(**_years(**{"2024": [_cve("CVE-2024-0001")]}), modified=[])
    _update(nvd, store)
    nvd.requests.clear()
    nvd.set(
        "modified", _cve("CVE-2024-0001", "2026-12-20T00:00:00.000", versionEndExcluding="1.27.0")
    )
    assert _update(nvd, store, NOW + timedelta(days=1)) == ["modified"]
    assert nvd.downloads() == ["modified.json.gz"]
    [record] = store.find("nginx", "nginx")
    assert record.configurations[0].nodes[0].matches[0].end_excluding == "1.27.0"
    nvd.requests.clear()
    assert _update(nvd, store, NOW + timedelta(days=2)) == []
    assert nvd.downloads() == []
    assert store.state()[0] == NOW + timedelta(days=2)


def test_data_older_than_the_changes_cover_is_brought_up_to_date_from_the_years(store):
    nvd = FakeNvd(**_years(), modified=[])
    _update(nvd, store)
    nvd.set("2025", _cve("CVE-2025-0001"))
    nvd.requests.clear()
    assert _update(nvd, store, NOW + timedelta(days=8)) == ["2025"]


def test_an_older_copy_never_replaces_a_later_one(store):
    later = _cve("CVE-2024-0001", "2026-12-20T00:00:00.000", versionEndExcluding="1.27.0")
    nvd = FakeNvd(
        **_years(**{"2024": [_cve("CVE-2024-0001", "2026-01-01T00:00:00.000")]}), modified=[later]
    )
    _update(nvd, store)
    [record] = store.find("nginx", "nginx")
    assert record.last_modified == "2026-12-20T00:00:00.000"


def test_rejected_record_is_dropped_and_cannot_come_back_from_an_older_copy(store):
    nvd = FakeNvd(**_years(**{"2024": [_cve("CVE-2024-0001")]}), modified=[])
    _update(nvd, store)
    rejected = _cve("CVE-2024-0001", "2026-12-20T00:00:00.000", status="Rejected")
    nvd.set("modified", rejected)
    _update(nvd, store, NOW + timedelta(days=1))
    assert store.find("nginx", "nginx") == []
    # The year file is a day behind and still has the record before it was rejected.
    nvd.set("2024", _cve("CVE-2024-0001", "2026-01-01T00:00:00.001"))
    _update(nvd, store, NOW + timedelta(days=9))
    assert store.find("nginx", "nginx") == []


def test_only_records_with_a_vulnerable_application_cpe_are_kept(store):
    os_only = _cve("CVE-2024-0002", criteria=LINUX)
    condition = _cve("CVE-2024-0003", vulnerable=False)
    nvd = FakeNvd(**_years(**{"2024": [_cve("CVE-2024-0001"), os_only, condition]}), modified=[])
    _update(nvd, store)
    assert store.count() == 1


def test_file_that_does_not_match_its_meta_is_refused_and_the_data_kept(store):
    nvd = FakeNvd(**_years(**{"2024": [_cve("CVE-2024-0001")]}), modified=[])
    _update(nvd, store)
    # The .meta of one file, and the content of another.
    meta, _ = _feed(_cve("CVE-2024-0009"))
    nvd.feeds["modified"] = (meta, gzip.compress(b'{"vulnerabilities": []}'))
    with pytest.raises(AdvisoryError, match="NVD modified file does not match its checksum"):
        _update(nvd, store, NOW + timedelta(days=1))
    assert [r.id for r in store.find("nginx", "nginx")] == ["CVE-2024-0001"]
    assert store.state()[0] == NOW


def test_failed_download_says_which_feed_and_keeps_the_data(store):
    nvd = FakeNvd(**_years(), modified=[])
    _update(nvd, store)
    del nvd.feeds["modified"]
    with pytest.raises(AdvisoryError, match="NVD modified data: it was not found"):
        _update(nvd, store, NOW + timedelta(days=1))
    assert store.state()[0] == NOW


def test_new_year_without_a_file_yet_is_skipped(store):
    nvd = FakeNvd(**_years(), modified=[])
    del nvd.feeds["2026"]
    assert "2026" not in _update(nvd, store)


def test_unreadable_file_leaves_nothing_of_the_write(store):
    nvd = FakeNvd(
        **_years(**{"2024": [_cve("CVE-2024-0001"), {"cve": {"id": "CVE-2024-0002"}}]}), modified=[]
    )
    with pytest.raises(AdvisoryError, match="NVD 2024 file cannot be read"):
        _update(nvd, store)
    assert store.state() is None
    assert store.count() == 0


def test_data_of_an_earlier_format_is_downloaded_again_from_nothing(store):
    nvd = FakeNvd(**_years(**{"2024": [_cve("CVE-2024-0001")]}), modified=[])
    _update(nvd, store)
    with sqlite3.connect(store.path) as connection:
        connection.execute("UPDATE nvd_state SET format = 0")
    nvd.set("2024")
    downloaded = _update(nvd, store, NOW + timedelta(days=1))
    assert "2024" in downloaded and "2002" in downloaded
    assert store.count() == 0


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        (NGINX, Cpe("a", "nginx", "nginx", "*")),
        (
            "cpe:2.3:a:f5:nginx_open_source:1.25.0:*:*:*:*:*:*:*",
            Cpe("a", "f5", "nginx_open_source", "1.25.0"),
        ),
        (
            "cpe:2.3:a:docker:docker:17.03.0:rc1:*:*:community:windows:*:*",
            Cpe("a", "docker", "docker", "17.03.0", "rc1", "windows"),
        ),
        ("cpe:2.3:a:vendor\\:x:pro\\\\duct:2:*", Cpe("a", "vendor\\:x", "pro\\\\duct", "2")),
        (LINUX, Cpe("o", "linux", "linux_kernel", "-")),
        ("cpe:2.2:a:nginx:nginx", None),
        ("cpe:2.3:x:nginx:nginx:1", None),
        ("cpe:2.3:a:nginx", None),
    ],
)
def test_cpe_names_are_split_at_unescaped_colons(name, expected):
    assert Cpe.parse(name) == expected
