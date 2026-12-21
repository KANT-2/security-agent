"""#63: the event holds the new vulnerabilities with a finding, chosen by code (AGT-05 step 2)."""

import asyncio
from collections import defaultdict
from datetime import UTC, datetime

import pytest

from agent.advisories import NVD, Advisory, AdvisoryStore, nvd_advisory
from agent.results import Finding, FixStatus, ServerReport
from agent.scan import AdvisoryEvent, AdvisoryEventKind, AffectedPackage, pick_record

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


def finding(server, advisory_id, package=None, ecosystem=None, location=None, version="1.0"):
    known_ecosystem, known_package = PACKAGES.get(advisory_id, ("Debian:12", "pkg"))
    return Finding(
        server,
        advisory_id,
        ecosystem or known_ecosystem,
        package or known_package,
        version,
        FixStatus.AVAILABLE,
        location=location,
    )


def report(server, *advisory_ids):
    return ServerReport(server, tuple(finding(server, a) for a in advisory_ids))


def event(store, *reports, kind=AdvisoryEventKind.ADVISORIES_CHANGED, new=NEW, kev=KEV, nvd=None):
    return AdvisoryEvent.from_reports(
        kind,
        reports,
        store,
        is_new=lambda advisory: advisory.id in new,
        in_kev=lambda advisory: advisory.id in kev,
        nvd=nvd,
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
    assert [(package.server, package.package) for package in first.affected] == [
        ("db1", "libssl3"),
        ("web1", "openssl"),
    ]


def test_the_event_keeps_its_kind_and_no_addresses(store):
    made = event(store, report("web1", "CVE-2026-1"), kind=AdvisoryEventKind.SERVER_CHANGED)
    assert made.kind is AdvisoryEventKind.SERVER_CHANGED
    assert made.servers == ("web1",), "only the registered name, never the address"


def test_each_vulnerability_keeps_its_servers_packages_and_versions(store):
    """#63: for the event record, where each one was found, under whichever package."""
    keep(store, Advisory("CVE-2026-1", "Debian:12", "libssl3", summary="New"))
    web1 = ServerReport(
        "web1",
        (
            finding("web1", "CVE-2026-1", "openssl", version="3.0.11-1~deb12u2"),
            finding("web1", "CVE-2026-2", version="1.22.1-9"),
        ),
    )
    db1 = ServerReport("db1", (finding("db1", "CVE-2026-1", "libssl3", version="3.0.9-1"),))
    made = event(store, web1, db1)
    assert made.affected_by("CVE-2026-1") == (
        AffectedPackage("CVE-2026-1", "db1", "Debian:12", "libssl3", "3.0.9-1"),
        AffectedPackage("CVE-2026-1", "web1", "Debian:12", "openssl", "3.0.11-1~deb12u2"),
    )
    assert made.affected_by("CVE-2026-2") == (
        AffectedPackage("CVE-2026-2", "web1", "Debian:12", "nginx", "1.22.1-9"),
    )
    assert made.servers == ("db1", "web1") == tuple(sorted({p.server for p in made.affected}))


def test_a_package_keeps_where_it_was_found(store):
    keep(store, Advisory("PYSEC-2026-1", "PyPI", "django", summary="New"))
    places = ("/srv/b/venv", "/srv/a/venv")
    found = tuple(finding("web1", "PYSEC-2026-1", "django", "PyPI", place) for place in places)
    made = event(store, ServerReport("web1", found), new={"PYSEC-2026-1"})
    assert [package.location for package in made.affected] == sorted(places)


def test_affected_packages_keep_when_the_snapshot_was_collected(store):
    """So the snapshot a version was read from can be found again by its server and time."""
    collected = datetime(2026, 12, 15, 3, 0, tzinfo=UTC)
    web1 = ServerReport("web1", (finding("web1", "CVE-2026-1"),), collected_at=collected)
    made = event(store, web1, report("db1", "CVE-2026-1"))
    assert [(p.server, p.collected_at) for p in made.affected] == [
        ("db1", None),
        ("web1", collected),
    ]


def test_only_vulnerabilities_in_the_event_have_affected_packages(store):
    """An old one outside KEV and one the store no longer has are not in the event, nor their
    packages."""
    keep(store, Advisory("CVE-2026-3", "Debian:12", "zlib", summary="New"))
    keep(store, Advisory("CVE-2026-3", "Debian:12", "zlib", withdrawn=True))
    made = event(
        store,
        report("web1", "CVE-2020-2", "CVE-2026-1"),
        ServerReport("db1", (finding("db1", "CVE-2026-3", "zlib"),)),
        new=NEW | {"CVE-2026-3"},
    )
    assert {package.advisory_id for package in made.affected} == {"CVE-2026-1"}
    assert made.affected_by("CVE-2020-2") == made.affected_by("CVE-2026-3") == ()
    assert made.servers == ("web1",)


def test_the_packages_follow_the_order_of_the_event(store):
    """New ones, then those only in KEV, then MAL- records; each sorted by server, package,
    location and version, so findings in another order give the same event (AGT-03)."""
    two = (
        finding("web1", "CVE-2026-1", version="3.0.2"),
        finding("web1", "CVE-2026-1", version="3.0.1"),
        finding("web1", "MAL-2026-1"),
        finding("web1", "CVE-2020-1"),
    )
    made = event(store, ServerReport("web1", two))
    assert made == event(store, ServerReport("web1", tuple(reversed(two))))
    assert [(p.advisory_id, p.version) for p in made.affected] == [
        ("CVE-2026-1", "3.0.1"),
        ("CVE-2026-1", "3.0.2"),
        ("CVE-2020-1", "1.0"),
        ("MAL-2026-1", "1.0"),
    ]


def test_an_id_cleaned_for_storing_finds_its_packages():
    """The history and the event record keep IDs with NUL replaced, so an ID read back from
    either still finds its packages."""
    record = Advisory("GHSA-\x00x", "PyPI", "pkg")
    found = AffectedPackage(record.id, "web1", "PyPI", "pkg", "1.0")
    made = AdvisoryEvent(AdvisoryEventKind.SERVER_CHANGED, (record,), affected=(found,))
    assert made.affected_by("GHSA-\ufffdx") == made.affected_by(record.id) == (found,)
    assert made.affected_by("GHSA-x") == ()


def test_the_record_is_picked_again_from_the_recorded_places(store):
    """classification-admin-api.md: the administrators' list and decisions take the record the
    event took, from the places it recorded, in any order. One record on two servers under two
    packages: only one package holds it."""
    keep(store, Advisory("CVE-2026-9", "Debian:12", "openssl", summary="In openssl"))
    first = ServerReport("db1", (finding("db1", "CVE-2026-9", "libssl3"),))
    later = ServerReport("web1", (finding("web1", "CVE-2026-9", "openssl"),))
    made = event(store, first, later, new={"CVE-2026-9"})
    [taken] = made.new
    places = made.affected_by("CVE-2026-9")
    assert [p.package for p in places] == ["libssl3", "openssl"]
    assert pick_record(store, "CVE-2026-9", places) == taken
    assert pick_record(store, "CVE-2026-9", tuple(reversed(places))) == taken
    assert pick_record(store, "CVE-2026-8", places) is None


def test_a_record_in_two_packages_is_picked_by_the_first_package(store):
    keep(
        store,
        Advisory("CVE-2026-9", "Debian:12", "openssl", summary="From openssl"),
        Advisory("CVE-2026-9", "Debian:12", "libssl3", summary="From libssl3"),
    )
    first = ServerReport("web1", (finding("web1", "CVE-2026-9", "openssl"),))
    later = ServerReport("db1", (finding("db1", "CVE-2026-9", "libssl3"),))
    for reports in ((first, later), (later, first)):
        made = event(store, *reports, new={"CVE-2026-9"})
        assert [record.summary for record in made.new] == ["From libssl3"]
        assert pick_record(store, "CVE-2026-9", made.affected) == made.new[0]


# NVD's findings (#108): software of other repositories, matched against NVD's records.


def nvd_report(server, *advisory_ids):
    return ServerReport(
        server,
        tuple(finding(server, a, "nginx", NVD, version="1.24.0-1~bookworm") for a in advisory_ids),
    )


def test_an_nvd_finding_takes_the_nvd_record(store, nvd_store):
    """#108: what NVD found is classified too, from NVD's description and publication date."""
    nvd = nvd_store(("CVE-2026-50", "2026-12-01T08:30:00.000", "A flaw in mp4."))
    made = event(store, nvd_report("web1", "CVE-2026-50"), new={"CVE-2026-50"}, nvd=nvd)
    assert made.new == (
        Advisory(
            "CVE-2026-50",
            NVD,
            "nginx",
            summary="A flaw in mp4.",
            published=datetime(2026, 12, 1, 8, 30, tzinfo=UTC),
        ),
    )
    assert [(p.server, p.ecosystem, p.package) for p in made.affected] == [("web1", NVD, "nginx")]


def test_new_and_kev_are_told_by_the_nvd_record(store, nvd_store):
    nvd = nvd_store(
        ("CVE-2026-50", "2026-12-20T00:00:00.000", "New."),
        ("CVE-2020-50", "2020-01-01T00:00:00.000", "Old, in KEV."),
        ("CVE-2020-51", "2020-01-01T00:00:00.000", "Old."),
    )
    since = datetime(2026, 12, 1, tzinfo=UTC)
    made = AdvisoryEvent.from_reports(
        AdvisoryEventKind.ADVISORIES_CHANGED,
        [nvd_report("web1", "CVE-2026-50", "CVE-2020-50", "CVE-2020-51")],
        store,
        is_new=lambda advisory: advisory.published is not None and advisory.published > since,
        in_kev=lambda advisory: advisory.id == "CVE-2020-50",
        nvd=nvd,
    )
    assert ids(made.new) == ["CVE-2026-50"]
    assert ids(made.kev) == ["CVE-2020-50"]


def test_an_nvd_finding_without_nvd_data_is_left_out(store, nvd_store):
    """Without the store, or without the record, it is left out as a withdrawn record is. It is
    still in the report and the alert."""
    reports = (nvd_report("web1", "CVE-2026-50"), report("web1", "CVE-2026-1"))
    assert ids(event(store, *reports, new={"CVE-2026-50", "CVE-2026-1"}).new) == ["CVE-2026-1"]
    empty = nvd_store()
    made = event(store, *reports, new={"CVE-2026-50", "CVE-2026-1"}, nvd=empty)
    assert ids(made.new) == ["CVE-2026-1"]


@pytest.mark.parametrize("release", ["Debian:12", "Ubuntu:22.04"])
def test_a_cve_found_by_osv_and_nvd_takes_the_osv_record(store, nvd_store, release):
    """The same question on every distribution: NVD sorts after Debian but before Ubuntu."""
    keep(store, Advisory("CVE-2026-60", release, "nginx", summary="From OSV"))
    nvd = nvd_store(("CVE-2026-60", "2026-12-01T00:00:00.000", "From NVD"))
    reports = (
        nvd_report("web1", "CVE-2026-60"),
        ServerReport("db1", (finding("db1", "CVE-2026-60", "nginx", release),)),
    )
    made = event(store, *reports, new={"CVE-2026-60"}, nvd=nvd)
    assert [record.summary for record in made.new] == ["From OSV"]
    assert pick_record(store, "CVE-2026-60", made.affected, nvd=nvd) == made.new[0]
    nvd_only = made.affected_by("CVE-2026-60")[1:]
    assert [p.ecosystem for p in nvd_only] == [NVD]
    assert pick_record(store, "CVE-2026-60", nvd_only, nvd=nvd).summary == "From NVD"


def test_nvd_time_without_a_zone_is_utc_and_an_unreadable_one_is_none(nvd_store):
    nvd = nvd_store(
        ("CVE-2026-50", "2026-12-01T08:30:00.000", "A."),
        ("CVE-2026-51", "", "B."),
    )
    assert nvd_advisory(nvd.get("CVE-2026-50"), "nginx").published == datetime(
        2026, 12, 1, 8, 30, tzinfo=UTC
    )
    assert nvd_advisory(nvd.get("CVE-2026-51"), "nginx").published is None
    assert nvd.get("CVE-2026-52") is None
