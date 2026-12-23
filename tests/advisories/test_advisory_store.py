import asyncio
import sqlite3
import time
from contextlib import closing
from datetime import UTC, datetime

import pytest

from agent.advisories import Advisory, AdvisoryError, AdvisoryStore, AffectedRange

UPDATED = datetime(2026, 12, 16, 10, 0, tzinfo=UTC)
LATER = datetime(2026, 12, 17, 10, 0, tzinfo=UTC)


def advisory(record, ecosystem="Debian:12", package="openssh", fixed="1:2", **fields):
    return Advisory(record, ecosystem, package, (AffectedRange("0", fixed),), **fields)


async def stream(*advisories, fail=False):
    for item in advisories:
        yield item
    if fail:
        raise ConnectionError("the download broke off")


@pytest.fixture
def store(tmp_path):
    return AdvisoryStore(tmp_path / "data" / "advisories.db")


def ids(store, ecosystem="Debian:12", package="openssh"):
    return [a.id for a in store.find(ecosystem, package)]


def test_only_the_given_releases_are_kept(store):
    asyncio.run(
        store.replace(
            "Debian:12",
            stream(advisory("B"), advisory("A"), advisory("C", "Debian:11"), advisory("D", "PyPI")),
            UPDATED,
        )
    )
    assert ids(store) == ["A", "B"]
    assert store.find("Debian:11", "openssh") == []
    assert store.updated_at("Debian:12") == UPDATED
    assert store.updated_at("Debian:11") is None


def test_data_of_several_releases_is_mapped_onto_them(store):
    """Red Hat repositories and Ubuntu Pro belong to the release packages name."""
    asyncio.run(
        store.replace_releases(
            ["Red Hat:enterprise_linux:9", "Ubuntu:22.04:LTS"],
            stream(
                advisory("RHSA-1", "Red Hat:enterprise_linux:9::baseos"),
                advisory("RHSA-2", "Red Hat:enterprise_linux:9::appstream"),
                advisory("RHSA-3", "Red Hat:rhel_eus:9.4::baseos"),
                advisory("USN-1", "Ubuntu:Pro:22.04:LTS"),
            ),
            UPDATED,
        )
    )
    assert ids(store, "Red Hat:enterprise_linux:9") == ["RHSA-1", "RHSA-2"]
    [pro] = store.find("Ubuntu:22.04:LTS", "openssh")
    assert pro == advisory("USN-1", "Ubuntu:Pro:22.04:LTS")


def test_advisories_come_back_as_they_went_in(store):
    kept = Advisory(
        "GHSA-1",
        "PyPI",
        "requests",
        (AffectedRange("2.0", last_affected="2.19.1"), AffectedRange("3.0")),
        ("1.0",),
        ("CVE-2018-18074",),
        "Leaks credentials",
        malicious=True,
    )
    asyncio.run(store.replace("PyPI", stream(kept), UPDATED))
    assert store.find("PyPI", "requests") == [kept]


def test_withdrawn_records_are_never_kept(store):
    asyncio.run(store.replace("Debian:12", stream(advisory("A", withdrawn=True)), UPDATED))
    assert ids(store) == []


def test_changes_replace_the_records_they_name(store):
    """A changed record is overwritten, and one that no longer affects the release is dropped."""
    asyncio.run(
        store.replace("Debian:12", stream(advisory("A"), advisory("B"), advisory("C")), UPDATED)
    )
    asyncio.run(
        store.merge(
            "Debian:12",
            stream(
                advisory("A", fixed="1:3"),
                advisory("B", "Debian:11"),
                Advisory("C", "", "", withdrawn=True),
                advisory("D"),
            ),
            LATER,
        )
    )
    assert [(a.id, a.ranges[0].fixed) for a in store.find("Debian:12", "openssh")] == [
        ("A", "1:3"),
        ("D", "1:2"),
    ]
    assert store.updated_at("Debian:12") == LATER


@pytest.mark.parametrize("replace", [True, False])
def test_interrupted_write_keeps_the_earlier_data(store, replace):
    asyncio.run(store.replace("Debian:12", stream(advisory("A")), UPDATED))
    write = store.replace if replace else store.merge
    with pytest.raises(ConnectionError):
        asyncio.run(write("Debian:12", stream(advisory("B"), fail=True), LATER))
    assert ids(store) == ["A"]
    assert store.updated_at("Debian:12") == UPDATED


def test_release_without_data_is_counted_as_empty(store):
    """It was downloaded, and OSV has nothing for it."""
    asyncio.run(store.replace("Debian:9", stream(advisory("A")), UPDATED))
    assert (store.updated_at("Debian:9"), store.count("Debian:9")) == (UPDATED, 0)
    assert store.count("Debian:12") == 0


def test_packages_are_found_by_their_normalized_name(store):
    """PyPI names differ in case and separators between records (VUL-04)."""
    asyncio.run(
        store.replace(
            "PyPI",
            stream(
                advisory("GHSA-1", "PyPI", "Django", "4.2.1"),
                advisory("PYSEC-1", "PyPI", "django", "4.2.2"),
                advisory("GHSA-2", "PyPI", "zope.interface", "5.0"),
            ),
            UPDATED,
        )
    )
    assert ids(store, "PyPI", "django") == ["GHSA-1", "PYSEC-1"]
    assert ids(store, "PyPI", "zope-interface") == ["GHSA-2"]


def test_records_are_found_by_their_id_or_an_alias_in_any_release(store):
    """CHK-03: for the vulnerabilities a check names. A mention in other fields is not one."""
    kept = [
        advisory("DEBIAN-CVE-1", aliases=("CVE-1",), summary='Not "CVE-2"'),
        advisory("DSA-1", aliases=("CVE-3", "CVE-4"), summary="CVE-5"),
    ]
    asyncio.run(store.replace("Debian:12", stream(*kept), UPDATED))
    known = ["DEBIAN-CVE-1", "CVE-1", "DSA-1", "CVE-3", "CVE-4"]
    unknown = ["CVE-2", "CVE-5", "CVE", "cve-1", "%", 'CVE-3", "CVE-4', ""]
    assert [each for each in known + unknown if store.names(each)] == known


def test_records_are_told_by_the_one_cve_they_are_about(store):
    """A record of several CVEs is a vulnerability of its own, as is one that names none."""
    asyncio.run(
        store.replace(
            "Debian:12",
            stream(
                advisory("DSA-1", aliases=("CVE-1",)), advisory("DSA-2", aliases=("CVE-1", "CVE-2"))
            ),
            UPDATED,
        )
    )
    pypi = [
        advisory("GHSA-1", "PyPI", "jinja2", aliases=("CVE-3", "PYSEC-1")),
        advisory("PYSEC-1", "PyPI", "jinja2", aliases=("CVE-3", "GHSA-1")),
        advisory("PYSEC-2", "PyPI", "jinja2", aliases=("GHSA-2",)),
    ]
    asyncio.run(store.replace("PyPI", stream(*pypi), UPDATED))
    asked = ["PYSEC-1", "GHSA-1", "GHSA-1", "PYSEC-2", "DSA-1", "DSA-2", "nobody", "%", ""]
    assert store.cves(asked) == {"DSA-1": "CVE-1", "GHSA-1": "CVE-3", "PYSEC-1": "CVE-3"}
    assert store.cves([]) == {}


def test_package_names_of_an_ecosystem_are_listed_once_each(store):
    """The Maven groupId lookup (#13) reads them once a match, from the package index alone."""
    records = [
        advisory(f"GHSA-{n}", "Maven", f"org.group{n % 5000}:artifact{n % 5000}", "2.0")
        for n in range(10_000)
    ]
    asyncio.run(store.replace("Maven", stream(*records), UPDATED))
    asyncio.run(store.replace("npm", stream(advisory("GHSA-x", "npm", "lodash")), UPDATED))
    started = time.perf_counter()
    names = store.package_names("Maven")
    took = time.perf_counter() - started
    assert len(names) == 5000
    assert names == sorted(set(names))
    assert "lodash" not in names
    assert store.package_names("PyPI") == []
    assert took < 1
    with closing(sqlite3.connect(store.path)) as connection:
        plan = connection.execute(
            "EXPLAIN QUERY PLAN SELECT DISTINCT package FROM advisories WHERE ecosystem = ?"
            " ORDER BY package",
            ("Maven",),
        ).fetchall()
    assert any("COVERING INDEX advisories_package" in row[-1] for row in plan)


def test_waiting_for_another_writer_leaves_the_rest_running(store):
    """The web server answers while another process, such as a scan by hand, writes."""
    asyncio.run(store.replace("Debian:12", stream(advisory("A")), UPDATED))

    async def both():
        with closing(sqlite3.connect(store.path, isolation_level=None)) as other:
            other.execute("BEGIN IMMEDIATE")
            write = asyncio.create_task(store.merge("Debian:12", stream(advisory("B")), LATER))
            started = time.monotonic()
            for _ in range(10):
                await asyncio.sleep(0.05)
            waited = time.monotonic() - started
            assert not write.done()
            other.execute("ROLLBACK")
        await write
        return waited

    assert asyncio.run(both()) < 5
    assert ids(store) == ["A", "B"]


def test_a_writer_that_never_ends_is_an_error(store, monkeypatch):
    monkeypatch.setattr("agent.advisories.advisory_store.LOCK_TIMEOUT_SECONDS", 0.3)
    asyncio.run(store.replace("Debian:12", stream(advisory("A")), UPDATED))
    with closing(sqlite3.connect(store.path, isolation_level=None)) as other:
        other.execute("BEGIN IMMEDIATE")
        with pytest.raises(AdvisoryError, match="could not be saved"):
            asyncio.run(store.merge("Debian:12", stream(advisory("B")), LATER))
    assert ids(store) == ["A"]
