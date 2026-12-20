"""#63: the event record shows each vulnerability's servers, packages and installed versions."""

import asyncio
from datetime import UTC, datetime, timedelta

import psycopg
import pytest

from agent.advisories import Advisory, AdvisoryStore
from agent.results import Finding, FixStatus, ServerReport
from agent.scan import (
    AdvisoryEvent,
    AdvisoryEventKind,
    AdvisoryEventStore,
    AffectedPackage,
    RecordedAdvisoryEvent,
)

NOW = datetime.now(UTC).replace(microsecond=0)
COLLECTED = NOW - timedelta(hours=1)
KIND = AdvisoryEventKind.ADVISORIES_CHANGED

NEW = Advisory("CVE-2026-1", "Debian:12", "openssl", summary="New")
KEV = Advisory("CVE-2020-1", "Debian:12", "bash", summary="Old, in KEV")
OLD = Advisory("CVE-2020-2", "Debian:12", "curl", summary="Old")
MAL = Advisory("MAL-2026-1", "npm", "evil", summary="New malicious", malicious=True)


@pytest.fixture
def events(database, empty_database):
    return AdvisoryEventStore(database)


async def _each(records):
    for record in records:
        yield record


def found(server, advisory, version, location=None):
    return Finding(
        server,
        advisory.id,
        advisory.ecosystem,
        advisory.package,
        version,
        FixStatus.AVAILABLE,
        location=location,
    )


def scanned(tmp_path):
    """The event of two servers' reports, as the automatic check writing would make it."""
    store = AdvisoryStore(tmp_path / "advisories.db")
    for release in ("Debian:12", "npm"):
        kept = [record for record in (NEW, KEV, OLD, MAL) if record.ecosystem == release]
        asyncio.run(store.merge(release, _each(kept), datetime.now(UTC)))
    web1 = ServerReport(
        "web1",
        (
            found("web1", NEW, "3.0.11-1~deb12u2"),
            found("web1", MAL, "1.0.0", "/srv/app/node_modules/evil"),
            found("web1", OLD, "7.88.1-10"),
        ),
        collected_at=COLLECTED,
    )
    db1 = ServerReport(
        "db1", (found("db1", NEW, "3.0.9-1"), found("db1", KEV, "5.2.15-2")), collected_at=COLLECTED
    )
    return AdvisoryEvent.from_reports(
        KIND,
        [web1, db1],
        store,
        is_new=lambda advisory: advisory.id in {NEW.id, MAL.id},
        in_kev=lambda advisory: advisory.id == KEV.id,
    )


def test_an_event_is_kept_with_each_vulnerabilitys_servers_packages_and_versions(
    events, database, tmp_path
):
    """#63: from the reports to the record and back, for each vulnerability."""
    made = scanned(tmp_path)
    added = events.add(made, NOW)
    [kept] = AdvisoryEventStore(database).recent()
    assert kept == added
    assert (kept.at, kept.kind) == (NOW, KIND)
    assert (kept.new, kept.kev, kept.malicious) == ((NEW.id,), (KEV.id,), (MAL.id,))
    assert (
        kept.affected
        == made.affected
        == (
            AffectedPackage(NEW.id, "db1", "Debian:12", "openssl", "3.0.9-1", None, COLLECTED),
            AffectedPackage(
                NEW.id, "web1", "Debian:12", "openssl", "3.0.11-1~deb12u2", None, COLLECTED
            ),
            AffectedPackage(KEV.id, "db1", "Debian:12", "bash", "5.2.15-2", None, COLLECTED),
            AffectedPackage(
                MAL.id, "web1", "npm", "evil", "1.0.0", "/srv/app/node_modules/evil", COLLECTED
            ),
        )
    )


def test_the_record_holds_registered_names_and_no_address(events, database, tmp_path):
    """#63 question 4 (proposal): servers by registered name only, never their address.

    What is pinned is the columns: neither table has one for an address. The store never reads
    the servers' registration, so an address could only come in through a new column.
    """
    events.add(scanned(tmp_path))
    with database.transaction() as connection:
        rows = connection.execute(
            "SELECT e::text FROM advisory_events e"
            " UNION ALL SELECT f::text FROM advisory_event_findings f"
        ).fetchall()
        columns = connection.execute(
            "SELECT table_name, column_name FROM information_schema.columns"
            " WHERE table_name IN ('advisory_events', 'advisory_event_findings')"
            " ORDER BY table_name, ordinal_position"
        ).fetchall()
    assert any("web1" in row for (row,) in rows)
    assert columns == [
        ("advisory_event_findings", "event_id"),
        ("advisory_event_findings", "at"),
        ("advisory_event_findings", "seq"),
        ("advisory_event_findings", "advisory_id"),
        ("advisory_event_findings", "category"),
        ("advisory_event_findings", "server"),
        ("advisory_event_findings", "ecosystem"),
        ("advisory_event_findings", "package"),
        ("advisory_event_findings", "version"),
        ("advisory_event_findings", "location"),
        ("advisory_event_findings", "collected_at"),
        ("advisory_events", "id"),
        ("advisory_events", "at"),
        ("advisory_events", "kind"),
    ]


def test_events_come_back_newest_first(events):
    kinds = list(AdvisoryEventKind)
    for minutes, kind in zip((2, 0, 1), kinds, strict=True):
        package = AffectedPackage(NEW.id, f"web{minutes}", "Debian:12", "openssl", "1.0")
        events.add(
            AdvisoryEvent(kind, (NEW,), affected=(package,)), NOW - timedelta(minutes=minutes)
        )
    recent = events.recent()
    assert [event.kind for event in recent] == [kinds[1], kinds[2], kinds[0]]
    assert [[p.server for p in event.affected] for event in recent] == [
        ["web0"],
        ["web1"],
        ["web2"],
    ]
    assert events.recent(limit=1) == recent[:1]


def test_an_event_without_vulnerabilities_is_kept(events):
    """The record still says that the event happened and when, by the database's clock."""
    before = datetime.now(UTC)
    added = events.add(AdvisoryEvent(AdvisoryEventKind.SCHEDULED_COLLECTION))
    assert events.recent() == [added]
    assert added.kind is AdvisoryEventKind.SCHEDULED_COLLECTION
    assert (added.new, added.kev, added.malicious, added.affected) == ((), (), (), ())
    assert before - timedelta(minutes=1) < added.at < datetime.now(UTC) + timedelta(minutes=1)


def test_text_postgres_cannot_hold_is_replaced(events):
    """NUL in an ID or a package name, as OSV data can hold, becomes U+FFFD, as in the
    classification history, so saving the event does not fail."""
    record = Advisory("GHSA-\x00x", "PyPI", "pk\x00g")
    package = AffectedPackage(record.id, "web1", "PyPI", "pk\x00g", "1.0\ud800", "/srv/\x00")
    added = events.add(AdvisoryEvent(KIND, (record,), affected=(package,)))
    assert events.recent() == [added]
    assert added.new == ("GHSA-\ufffdx",)
    assert added.affected == (
        AffectedPackage("GHSA-\ufffdx", "web1", "PyPI", "pk\ufffdg", "1.0\ufffd", "/srv/\ufffd"),
    )


def test_records_that_share_an_id_once_cleaned_are_kept_once(events):
    """The classifier asks them once, as one vulnerability."""
    with_nul, replaced = (
        Advisory("GHSA-\x00x", "PyPI", "pkg"),
        Advisory("GHSA-\ufffdx", "PyPI", "pkg"),
    )
    package = AffectedPackage(replaced.id, "web1", "PyPI", "pkg", "1.0")
    added = events.add(AdvisoryEvent(KIND, (with_nul, replaced), affected=(package,)))
    assert (added.new, added.affected) == ((replaced.id,), (package,))


@pytest.mark.parametrize(
    ("made", "error"),
    [
        # Only the names of the servers, as tests elsewhere build events.
        (AdvisoryEvent(KIND, (NEW,), servers=("web1",)), "No affected package"),
        (
            AdvisoryEvent(
                KIND,
                kev=(KEV,),
                affected=(AffectedPackage(NEW.id, "web1", "Debian:12", "openssl", "1.0"),),
            ),
            "No affected package",
        ),
        (
            AdvisoryEvent(
                KIND, affected=(AffectedPackage(NEW.id, "web1", "Debian:12", "openssl", "1.0"),)
            ),
            "of no vulnerability",
        ),
    ],
)
def test_an_event_that_would_lose_part_of_itself_is_refused(events, made, error):
    """The record keeps vulnerabilities through their packages, so nothing is dropped unseen."""
    with pytest.raises(ValueError, match=error):
        events.add(made)
    assert events.recent() == []


def test_an_unknown_kind_is_refused(events):
    """The kind is checked in code, not by the table, as the task of a model call is (#87)."""
    with pytest.raises(ValueError):
        events.add(AdvisoryEvent("collection_failed"))
    assert events.recent() == []


def test_events_go_to_the_partition_of_their_month(events, database):
    this_month = NOW.replace(day=1, hour=12)
    last_month = (this_month - timedelta(days=1)).replace(day=1)
    package = AffectedPackage(NEW.id, "web1", "Debian:12", "openssl", "1.0")
    for at in (last_month, this_month):
        events.add(AdvisoryEvent(KIND, (NEW,), affected=(package,)), at)
    with database.transaction() as connection:
        for table in ("advisory_events", "advisory_event_findings"):
            months = connection.execute(
                f"SELECT DISTINCT tableoid::regclass::text FROM {table}"
            ).fetchall()
            assert sorted(m for (m,) in months) == [
                f"{table}_y{at:%Y}m{at:%m}" for at in (last_month, this_month)
            ]


@pytest.mark.parametrize(
    "statement",
    [
        "UPDATE advisory_events SET kind = 'server_changed'",
        "DELETE FROM advisory_events",
        "UPDATE advisory_event_findings SET version = '9.9'",
        "DELETE FROM advisory_event_findings",
    ],
)
def test_app_cannot_change_or_delete_events(events, database, tmp_path, statement):
    """The record is only added to (AGENTS.md)."""
    events.add(scanned(tmp_path))
    with pytest.raises(psycopg.errors.InsufficientPrivilege), database.transaction() as c:
        c.execute(statement)


def test_a_recorded_event_is_what_the_record_gives_back(events):
    package = AffectedPackage(KEV.id, "db1", "Debian:12", "bash", "5.2", None, COLLECTED)
    added = events.add(AdvisoryEvent(KIND, kev=(KEV,), affected=(package,)), NOW)
    assert added == RecordedAdvisoryEvent(added.id, NOW, KIND, kev=(KEV.id,), affected=(package,))


def test_the_latest_event_with_a_vulnerability_is_found(events, tmp_path):
    """For the administrators' answers: only a vulnerability an event recorded can be decided
    (classification-admin-api.md)."""
    first = events.add(scanned(tmp_path), NOW - timedelta(days=2))
    later = events.add(scanned(tmp_path), NOW - timedelta(days=1))
    events.add(AdvisoryEvent(KIND), NOW)
    assert events.latest_with(NEW.id) == later != first
    assert events.latest_with(OLD.id) is None, "found but not in the event"
    assert events.latest_with("GHSA-none") is None


def test_a_recorded_event_tells_a_vulnerabilitys_list_and_places(events, tmp_path):
    kept = events.add(scanned(tmp_path))
    assert [kept.category(i) for i in (NEW.id, KEV.id, MAL.id, OLD.id)] == [
        "new",
        "kev",
        "malicious",
        None,
    ]
    assert [p.server for p in kept.affected_by(NEW.id)] == ["db1", "web1"]
    assert kept.affected_by(OLD.id) == ()


def test_an_id_with_nul_finds_its_event(events):
    odd = Advisory("GHSA-\x00x", "PyPI", "pkg")
    package = AffectedPackage(odd.id, "web1", "PyPI", "pkg", "1.0")
    kept = events.add(AdvisoryEvent(KIND, (odd,), affected=(package,)))
    assert events.latest_with("GHSA-\x00x") == kept
    assert events.latest_with("GHSA-\ufffdx") == kept
