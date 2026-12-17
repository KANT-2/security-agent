"""#63: the event holds the new vulnerabilities with a finding, chosen by code (AGT-05 step 2)."""

import asyncio
from collections import defaultdict
from datetime import UTC, datetime

import pytest

from agent.advisories import Advisory, AdvisoryStore
from agent.results import Finding, FixStatus, ServerReport
from agent.scan import AdvisoryEvent, AdvisoryEventKind

RECORDS = (
    Advisory("CVE-2026-1", "Debian:12", "openssl", summary="New"),
    Advisory("CVE-2026-2", "Debian:12", "nginx", summary="New"),
    Advisory("CVE-2020-1", "Debian:12", "bash", summary="Old, in KEV"),
    Advisory("CVE-2020-2", "Debian:12", "curl", summary="Old"),
    Advisory("MAL-2026-1", "npm", "evil", summary="New malicious", malicious=True),
    Advisory("MAL-2020-1", "npm", "old-evil", summary="Old malicious", malicious=True),
)
PACKAGES = {record.id: (record.ecosystem, record.package) for record in RECORDS}
NEW = {"CVE-2026-1", "CVE-2026-2", "MAL-2026-1"}
KEV = {"CVE-2020-1"}


class CountingStore(AdvisoryStore):
    def __init__(self, path):
        super().__init__(path)
        self.read = []

    def find(self, ecosystem, package):
        self.read.append((ecosystem, package))
        return super().find(ecosystem, package)


async def _each(records):
    for record in records:
        yield record


@pytest.fixture
def store(tmp_path):
    """The data the reports were matched against."""
    made = CountingStore(tmp_path / "advisories.db")
    keep(made, *RECORDS)
    return made


def keep(store, *records):
    by_release = defaultdict(list)
    for record in records:
        by_release[record.ecosystem].append(record)
    for release, kept in by_release.items():
        asyncio.run(store.merge(release, _each(kept), datetime.now(UTC)))


def finding(server, advisory_id, package=None, ecosystem=None, location=None):
    known_ecosystem, known_package = PACKAGES.get(advisory_id, ("Debian:12", "pkg"))
    return Finding(
        server,
        advisory_id,
        ecosystem or known_ecosystem,
        package or known_package,
        "1.0",
        FixStatus.AVAILABLE,
        location=location,
    )


def report(server, *advisory_ids):
    return ServerReport(server, tuple(finding(server, a) for a in advisory_ids))


def event(store, *reports, kind=AdvisoryEventKind.ADVISORIES_CHANGED, new=NEW, kev=KEV):
    return AdvisoryEvent.from_reports(
        kind,
        reports,
        store,
        is_new=lambda advisory: advisory.id in new,
        in_kev=lambda advisory: advisory.id in kev,
    )


def ids(advisories):
    return [advisory.id for advisory in advisories]


def test_a_vulnerability_on_many_servers_is_in_the_event_once(store):
    made = event(store, report("web1", "CVE-2026-1"), report("db1", "CVE-2026-1"))
    assert ids(made.advisories) == ["CVE-2026-1"]
    assert made.servers == ("db1", "web1")


def test_new_ones_come_before_those_in_kev(store):
    made = event(store, report("web1", "CVE-2020-1", "CVE-2026-2", "CVE-2026-1"))
    assert ids(made.new) == ["CVE-2026-1", "CVE-2026-2"]
    assert ids(made.kev) == ["CVE-2020-1"]
    assert ids(made.advisories) == ["CVE-2026-1", "CVE-2026-2", "CVE-2020-1"]


def test_a_new_one_in_kev_is_with_the_new_ones(store):
    made = event(
        store, report("web1", "CVE-2020-1", "CVE-2026-1"), kev={"CVE-2020-1", "CVE-2026-1"}
    )
    assert ids(made.new) == ["CVE-2026-1"]
    assert ids(made.kev) == ["CVE-2020-1"]


def test_old_ones_outside_kev_are_left_out(store):
    """They are covered by check shapes (#99). Their findings and alerts do not change."""
    made = event(store, report("web1", "CVE-2020-2"), report("db1", "CVE-2026-1"))
    assert ids(made.advisories) == ["CVE-2026-1"]
    assert made.servers == ("db1",), "a server only with left-out ones is not named"


def test_a_vulnerability_without_a_finding_is_not_in_the_event(store):
    assert event(store, report("web1")) == AdvisoryEvent(AdvisoryEventKind.ADVISORIES_CHANGED)


def test_new_malicious_records_are_kept_apart(store):
    """Code answers them; they are never asked (12/16 decision on #49)."""
    made = event(store, report("web1", "MAL-2026-1", "MAL-2020-1", "CVE-2026-1"))
    assert ids(made.advisories) == ["CVE-2026-1"]
    assert ids(made.malicious) == ["MAL-2026-1"]
    assert made.servers == ("web1",)


def test_a_record_the_store_no_longer_has_is_left_out(store):
    """Such as one withdrawn since the scan: the store never keeps withdrawn records."""
    keep(store, Advisory("CVE-2026-3", "Debian:12", "zlib", summary="New"))
    keep(store, Advisory("CVE-2026-3", "Debian:12", "zlib", withdrawn=True))
    assert store.find("Debian:12", "zlib") == []
    gone = ServerReport(
        "web1",
        (
            finding("web1", "CVE-2026-3", "zlib"),
            finding("web1", "CVE-2026-4", "zlib"),
            finding("web1", "CVE-2026-1", "nginx"),
        ),
    )
    made = event(store, gone, new={"CVE-2026-1", "CVE-2026-3", "CVE-2026-4"})
    assert made == AdvisoryEvent(AdvisoryEventKind.ADVISORIES_CHANGED)


def test_a_record_found_under_a_later_finding_is_kept(store):
    """The first finding's package may not hold the record; another server's may."""
    first = ServerReport("db1", (finding("db1", "CVE-2026-1", "libssl3"),))
    later = ServerReport("web1", (finding("web1", "CVE-2026-1", "openssl"),))
    made = event(store, first, later)
    assert ids(made.advisories) == ["CVE-2026-1"]
    assert made.servers == ("db1", "web1")


def test_each_package_is_read_once(store):
    event(
        store,
        report("web1", "CVE-2026-1", "CVE-2026-2"),
        report("db1", "CVE-2026-1", "CVE-2026-2"),
        report("app1", "CVE-2026-1"),
    )
    assert sorted(store.read) == [("Debian:12", "nginx"), ("Debian:12", "openssl")]


def test_a_package_is_read_under_its_normalized_name(store):
    keep(store, Advisory("PYSEC-2026-1", "PyPI", "Django", summary="New"))
    made = event(
        store,
        ServerReport("web1", (finding("web1", "PYSEC-2026-1", "Django", "PyPI"),)),
        new={"PYSEC-2026-1"},
    )
    assert ids(made.advisories) == ["PYSEC-2026-1"]
    assert store.read == [("PyPI", "django")]


def test_a_finding_of_an_unknown_ecosystem_is_left_out(store):
    odd = ServerReport("web1", (finding("web1", "CVE-2026-1", "openssl", "Plan9:4"),))
    assert event(store, odd) == AdvisoryEvent(AdvisoryEventKind.ADVISORIES_CHANGED)


def test_the_order_of_the_reports_does_not_matter(store):
    """AGT-03: the same findings give the same event, and so the same questions."""
    keep(store, Advisory("CVE-2026-1", "Debian:12", "libssl3", summary="New"))
    web1 = ServerReport("web1", (finding("web1", "CVE-2026-1", "openssl"),))
    db1 = ServerReport("db1", (finding("db1", "CVE-2026-1", "libssl3"),))
    first = event(store, web1, db1)
    assert first == event(store, db1, web1)
    assert [advisory.package for advisory in first.advisories] == ["libssl3"]


def test_the_event_keeps_its_kind_and_no_addresses(store):
    made = event(store, report("web1", "CVE-2026-1"), kind=AdvisoryEventKind.SERVER_CHANGED)
    assert made.kind is AdvisoryEventKind.SERVER_CHANGED
    assert made.servers == ("web1",), "only the registered name, never the address"
