import asyncio
from datetime import UTC, datetime, timedelta

import pytest

from agent.advisories import Advisory, AdvisoryError, AdvisoryStore, AffectedRange, OsvClient


async def collect(iterator):
    return [advisory async for advisory in iterator]


def test_requests_contain_no_server_information(osv, servers):
    """Only ecosystem names and record ids are sent."""
    osv.add("Red Hat", osv.record("RHSA-2024:4312", "Red Hat:enterprise_linux:9::baseos", "x"))
    client = OsvClient(osv.transport)

    async def everything():
        await collect(client.fetch_all("Red Hat"))
        await client.changed_ids("Red Hat", datetime(2025, 1, 1, tzinfo=UTC))
        await collect(client.fetch("Red Hat", ["RHSA-2024:4312"]))

    asyncio.run(everything())
    assert osv.paths() == [
        "/Red Hat/all.zip",
        "/Red Hat/modified_id.csv",
        "/Red Hat/RHSA-2024:4312.json",
    ]
    web1 = servers.get("web1")
    for request in osv.requests:
        assert request.method == "GET"
        assert request.content == b""
        assert not request.url.query
        sent = f"{request.url} {dict(request.headers)}"
        assert web1.name not in sent and web1.address not in sent


def test_every_package_of_a_record_is_an_advisory(osv):
    record = osv.record("DSA-1", "Debian:12", "openssh", "1:2", upstream=["CVE-1"], aliases=["X"])
    record["affected"].append(
        {
            "package": {"ecosystem": "Debian:11", "name": "openssh"},
            "ranges": [
                {"type": "GIT", "events": [{"introduced": "abc"}]},
                {"type": "ECOSYSTEM", "events": [{"introduced": "1"}, {"last_affected": "1.5"}]},
            ],
            "versions": ["1.0"],
        }
    )
    osv.add("Debian", record)
    advisories = asyncio.run(collect(OsvClient(osv.transport).fetch_all("Debian")))
    assert advisories == [
        Advisory("DSA-1", "Debian:12", "openssh", (AffectedRange("0", "1:2"),), (), ("X", "CVE-1")),
        Advisory(
            "DSA-1",
            "Debian:11",
            "openssh",
            (AffectedRange("1", last_affected="1.5"),),
            (),
            ("X", "CVE-1"),
        ),
    ]


def test_versions_are_kept_only_without_comparable_ranges(osv):
    record = osv.record("GHSA-1", "PyPI", "pkg")
    record["affected"][0]["ranges"] = [{"type": "GIT", "events": [{"introduced": "abc"}]}]
    record["affected"][0]["versions"] = ["1.0", "1.1"]
    osv.add("PyPI", record)
    [advisory] = asyncio.run(collect(OsvClient(osv.transport).fetch_all("PyPI")))
    assert (advisory.ranges, advisory.versions) == ((), ("1.0", "1.1"))


@pytest.mark.parametrize(("ecosystem", "kept"), [("Maven", ("1.0", "1.1")), ("PyPI", ())])
def test_releases_are_kept_beside_the_ranges_for_maven_alone(osv, tmp_path, ecosystem, kept):
    """They tell a library from a jar that only shares its name (VUL-04)."""
    record = osv.record("GHSA-1", ecosystem, "pkg", "2.0")
    record["affected"][0]["versions"] = ["1.0", "1.1"]
    osv.add(ecosystem, record)
    client, store = OsvClient(osv.transport), AdvisoryStore(tmp_path / "advisories.db")
    asyncio.run(store.replace(ecosystem, client.fetch_all(ecosystem), datetime.now(UTC)))
    [advisory] = store.find(ecosystem, "pkg")
    assert (len(advisory.ranges), advisory.versions, advisory.releases) == (1, (), kept)


def test_second_fix_does_not_reopen_a_range(osv):
    """As in some Alpine records: introduced 0, fixed A, fixed B."""
    record = osv.record("ALPINE-CVE-2018-12126", "Alpine:v3.20", "intel-ucode", "20190514a-r0")
    record["affected"][0]["ranges"][0]["events"].append({"fixed": "20190618-r0"})
    osv.add("Alpine", record)
    [advisory] = asyncio.run(collect(OsvClient(osv.transport).fetch_all("Alpine")))
    assert advisory.ranges == (AffectedRange("0", "20190514a-r0"),)


def test_changes_are_read_up_to_the_given_time(osv):
    now = datetime.now(UTC)
    osv.add("Debian", osv.record("OLD", "Debian:12", "a"), now - timedelta(days=2))
    osv.add("Debian", osv.record("NEW", "Debian:12", "b"), now)
    changed = asyncio.run(OsvClient(osv.transport).changed_ids("Debian", now - timedelta(days=1)))
    assert changed == ["NEW"]


def test_record_without_packages_or_gone_is_withdrawn(osv):
    osv.add("Debian", {"id": "EMPTY", "affected": []})
    withdrawn = {"withdrawn": "2026-12-01T00:00:00Z"}
    osv.add("Debian", osv.record("DEBIAN-CVE-2024-6387", "Debian:12", "openssh", **withdrawn))
    ids = ["EMPTY", "GONE", "DEBIAN-CVE-2024-6387"]
    advisories = asyncio.run(collect(OsvClient(osv.transport).fetch("Debian", ids)))
    assert [(a.id, a.package, a.withdrawn) for a in advisories] == [
        ("EMPTY", "", True),
        ("GONE", "", True),
        ("DEBIAN-CVE-2024-6387", "openssh", True),
    ]


@pytest.mark.parametrize("path", ["/Debian/all.zip", "/Debian/modified_id.csv", "/Debian/X.json"])
def test_failed_download_is_an_advisory_error(osv, path):
    osv.add("Debian", osv.record("X", "Debian:12", "a"))
    osv.failing.add(path.lstrip("/"))
    client = OsvClient(osv.transport)

    async def download():
        if path.endswith("all.zip"):
            await collect(client.fetch_all("Debian"))
        elif path.endswith(".csv"):
            await client.changed_ids("Debian", datetime(2025, 1, 1, tzinfo=UTC))
        else:
            await collect(client.fetch("Debian", ["X"]))

    with pytest.raises(AdvisoryError, match="HTTP 500"):
        asyncio.run(download())


@pytest.mark.parametrize(
    "published, expected",
    [
        ("2026-12-01T09:30:00Z", datetime(2026, 12, 1, 9, 30, tzinfo=UTC)),
        ("2026-12-01T01:00:00.123456789+09:00", datetime(2026, 11, 30, 16, 0, 0, 123456, UTC)),
        ("2026-12-01", datetime(2026, 12, 1, tzinfo=UTC)),
        ("someday", None),
        (None, None),
        (20261201, None),
    ],
    ids=["utc", "nanoseconds in another zone", "date only", "unreadable", "none", "a number"],
)
def test_the_publication_date_is_kept_in_utc(osv, published, expected):
    """AGT-05 (2026-12-20): a vulnerability is new by when OSV says it was published. One that
    cannot be read is never new, and does not stop the download."""
    fields = {} if published is None else {"published": published}
    osv.add("Debian", osv.record("DSA-1", "Debian:12", "openssh", "1:2", **fields))
    [advisory] = asyncio.run(collect(OsvClient(osv.transport).fetch_all("Debian")))
    assert advisory.published == expected


@pytest.mark.parametrize("limit", ["MOST_RECORD_BYTES", "MOST_ARCHIVE_BYTES"])
def test_data_larger_than_it_can_be_is_not_read(osv, monkeypatch, limit):
    """SEC-06: neither one record, alone or in the archive, nor the archive itself."""
    osv.add("Debian", osv.record("X", "Debian:12", "a", summary="long " * 100))
    monkeypatch.setattr(f"agent.advisories.osv_client.{limit}", 100)
    client = OsvClient(osv.transport)
    with pytest.raises(AdvisoryError, match="larger than"):
        asyncio.run(collect(client.fetch_all("Debian")))
    if limit == "MOST_RECORD_BYTES":
        with pytest.raises(AdvisoryError, match="larger than"):
            asyncio.run(collect(client.fetch("Debian", ["X"])))


def test_why_a_record_is_vulnerable_is_read_and_kept_short(osv):
    """Debian, Ubuntu and Alpine write only details, and no summary (AGT-02)."""
    record = osv.record("DEBIAN-CVE-1", "Debian:12", "openssh", "1:2", upstream=["CVE-1"])
    record["details"] = "  A race in sshd.\n"
    long = osv.record("DEBIAN-CVE-2", "Debian:12", "openssh", "1:2")
    long["details"] = "x" * 100_000
    osv.add("Debian", record)
    osv.add("Debian", long)
    first, second = asyncio.run(collect(OsvClient(osv.transport).fetch_all("Debian")))
    assert (first.summary, first.details) == ("", "A race in sshd.")
    assert len(second.details) == 8_000 and second.details.endswith("…")
