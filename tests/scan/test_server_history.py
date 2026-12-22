"""#209: what the scans of a server did and changed over time, for administrators."""

import asyncio
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import create_autospec
from uuid import uuid4

import psycopg
import pytest

from agent.results import CheckResult, Finding, FixStatus, ServerReport, Status, Unknown
from agent.results import UnknownReason as Reason
from agent.scan import (
    HistoryChangeKind,
    LookAction,
    ReportStore,
    Scanner,
    ScanRunLog,
    ScheduledScan,
    ServerHistoryStore,
    ServerLookLog,
    ServerScanLog,
    SuppressionStore,
    SuppressionTarget,
    server_history_store,
)
from agent.servers import Server, ServerStore
from agent.snapshots import ServerChange, ServerChangeKind, Snapshot
from agent.users import UserStore

AT = datetime(2026, 12, 22, 3, 0, tzinfo=UTC)
BASH = Finding("web1", "CVE-1", "Debian:12", "bash", "5.2-1", FixStatus.AVAILABLE, "5.2-2")
EVIL = Finding("web1", "MAL-1", "PyPI", "evil", "1.0", FixStatus.NONE, malicious=True)
WEB1 = Server("web1", "192.0.2.1", "scan", Path("/keys/scan"), "ssh-ed25519 AAAA")


@pytest.fixture
def servers(database, empty_database):
    store = ServerStore(database)
    store.add(WEB1, actor=None)
    return store


@pytest.fixture
def looks(database, servers):
    return ServerLookLog(database)


@pytest.fixture
def reports(database, servers):
    return ReportStore(database)


@pytest.fixture
def history(database, servers):
    return ServerHistoryStore(database)


def check(status, version=1):
    unknown = Unknown("telnet_open", Reason.CHECK_FAILED) if status is Status.UNKNOWN else None
    return CheckResult("web1", "telnet_open", status, unknown=unknown, version=version)


def report(*findings, checks=(), unknowns=()):
    return ServerReport("web1", findings, tuple(checks), tuple(unknowns), AT)


def told(scan):
    return [(change.name, change.gone) for change in scan.changes]


def test_each_scan_tells_what_it_did_and_changed(history, looks, reports):
    looks.add("web1", LookAction.COLLECTED)
    reports.save(report(BASH, EVIL))
    looks.add("web1", LookAction.KEPT)
    reports.save(report(BASH, EVIL))
    looks.add("web1", LookAction.COLLECTED, ServerChangeKind.PACKAGES_CHANGED)
    reports.save(report(EVIL))

    found = history.of("web1")
    assert found.before is None
    third, second, first = found.scans
    assert (first.action, first.reason) == (LookAction.COLLECTED, None)
    # Malicious packages come first.
    assert told(first) == [("MAL-1", False), ("CVE-1", False)]
    assert first.changes[1].package == "Debian:12/bash 5.2-1"
    assert (second.action, second.changes) == (LookAction.KEPT, ())
    assert third.reason is ServerChangeKind.PACKAGES_CHANGED
    assert told(third) == [("CVE-1", True)]


def test_a_scan_that_read_only_a_part_says_nothing_is_gone(history, looks, reports):
    looks.add("web1", LookAction.COLLECTED)
    reports.save(report(BASH))
    looks.add("web1", LookAction.COLLECTED, ServerChangeKind.REBOOTED)
    reports.save(report(unknowns=[Unknown("dpkg", Reason.TIMED_OUT)]))
    looks.add("web1", LookAction.KEPT)
    reports.save(report(BASH))
    back, partly, _ = history.of("web1").scans
    assert told(partly) == [("dpkg", False)]
    assert partly.changes[0].reason is Reason.TIMED_OUT
    assert told(back) == [("dpkg", True)]


def test_checks_tell_their_verdicts_not_their_rows(history, looks, reports):
    steps = [
        [check(Status.OK)],
        [check(Status.VULNERABLE)],
        [check(Status.VULNERABLE, 2)],
        [check(Status.UNKNOWN, 2)],
        [check(Status.VULNERABLE, 2)],
        [check(Status.OK, 2)],
        [check(Status.OK, 3)],
        [check(Status.VULNERABLE, 3)],
        [],
    ]
    for checks in steps:
        looks.add("web1", LookAction.KEPT)
        reports.save(report(checks=checks))
    changes = [
        [(c.name, c.status, c.gone) for c in scan.changes]
        for scan in reversed(history.of("web1").scans)
    ]
    assert changes == [
        [],
        [("telnet_open@1", Status.VULNERABLE, False)],
        [("telnet_open@2", Status.VULNERABLE, False)],
        [("telnet_open@2", Status.UNKNOWN, False)],
        [("telnet_open@2", Status.UNKNOWN, True)],
        [("telnet_open@2", Status.OK, False)],
        [],
        [("telnet_open@3", Status.VULNERABLE, False)],
        [("telnet_open@3", Status.VULNERABLE, True)],
    ]


def test_an_administrators_scans_are_told_apart(history, database, reports):
    admin = UserStore(database).create_admin("admin").id
    log = ServerScanLog(database)
    done, failed, running = uuid4(), uuid4(), uuid4()
    log.started(done, "web1", actor=admin)
    reports.save(report(BASH))
    log.finished(done, "web1", Status.VULNERABLE, actor=admin)
    log.started(failed, "web1", actor=admin)
    log.failed(failed, "web1", "OSError", actor=admin)
    log.started(running, "web1", actor=admin)
    last, second, first = history.of("web1").scans
    assert first.manual and first.started_by == "admin" and first.verdict is Status.VULNERABLE
    assert told(first) == [("CVE-1", False)]
    assert (second.failure, second.ended) == ("OSError", True)
    # Not told as finished (CHK-04).
    assert (last.ended, last.verdict, last.failure) == (False, None, "")


def test_runs_from_before_looks_were_recorded_are_still_scans(history, database, looks, reports):
    runs = ScanRunLog(database)
    runs.started()
    reports.save(report(BASH))
    runs.finished()
    runs.started()
    looks.add("web1", LookAction.KEPT)
    runs.failed("OSError")
    # Run from the command line, which records no run.
    looks.add("web1", LookAction.JUDGED)
    command, failed, old = history.of("web1").scans
    assert (old.action, old.failure, told(old)) == (None, "", [("CVE-1", False)])
    assert (failed.action, failed.failure) == (LookAction.KEPT, "OSError")
    assert (command.action, command.failure) == (LookAction.JUDGED, "")


def test_changes_of_a_scan_that_left_no_record_are_not_lost(history, looks, reports):
    reports.save(report(BASH))
    looks.add("web1", LookAction.KEPT)
    looked, unrecorded = history.of("web1").scans
    assert looked.changes == ()
    assert (unrecorded.action, told(unrecorded)) == (None, [("CVE-1", False)])


def test_suppressions_are_told_when_made_and_ended(history, database, postgres):
    admin = UserStore(database).create_admin("admin").id
    store = SuppressionStore(database)
    until = datetime.now(UTC) + timedelta(days=30)
    made = store.suppress(SuppressionTarget.ADVISORY, "CVE-1", "later", until, actor=admin)
    assert [s.event for s in history.of("web1").suppressions] == ["made"]
    store.revoke(made.id, actor=admin)
    ended, begun = history.of("web1").suppressions
    assert (ended.event, ended.login, begun.event, begun.login) == (
        "revoked",
        "admin",
        "made",
        "admin",
    )
    assert (begun.target, begun.reason, begun.until) == ("CVE-1", "later", until)
    with psycopg.connect(postgres.owner_url) as owner:
        owner.execute("TRUNCATE suppression_revocations")
        owner.execute("UPDATE suppressions SET expires_at = clock_timestamp()")
    assert [(s.event, s.login) for s in history.of("web1").suppressions] == [
        ("expired", None),
        ("made", "admin"),
    ]


def test_it_comes_in_parts_without_gaps_or_repeats(history, looks, reports, monkeypatch):
    monkeypatch.setattr(server_history_store, "SCANS", 2)
    names = [f"CVE-{number}" for number in range(5)]
    for name in names:
        looks.add("web1", LookAction.KEPT)
        finding = Finding("web1", name, "Debian:12", "bash", "1", FixStatus.NONE)
        reports.save(report(finding, unknowns=[Unknown("x", Reason.TIMED_OUT)]))
    seen, before = [], None
    for _ in range(3):
        part = history.of("web1", before)
        seen += [c.name for scan in part.scans for c in scan.changes if c.name != "x"]
        before = part.before
    assert before is None
    assert seen == names[::-1]


def test_a_run_whose_look_is_in_the_part_before_is_not_told_twice(
    history, database, looks, monkeypatch
):
    monkeypatch.setattr(server_history_store, "SCANS", 1)
    runs = ScanRunLog(database)
    for old in (True, False, False, True):
        runs.started()
        if not old:
            looks.add("web1", LookAction.KEPT)
        runs.finished()
    seen, before = [], None
    while True:
        part = history.of("web1", before)
        seen += [scan.action for scan in part.scans]
        before = part.before
        if before is None:
            break
    assert seen == [None, LookAction.KEPT, LookAction.KEPT, None]


def test_a_long_list_of_changes_says_how_many_it_leaves_out(history, looks, reports, monkeypatch):
    monkeypatch.setattr(server_history_store, "MOST_CHANGES", 1)
    looks.add("web1", LookAction.KEPT)
    reports.save(report(BASH, EVIL))
    [scan] = history.of("web1").scans
    assert (told(scan), scan.more) == ([("MAL-1", False)], 1)


def test_a_server_registered_again_gets_none_of_the_old_ones(history, looks, reports, servers):
    looks.add("web1", LookAction.COLLECTED)
    reports.save(report(BASH))
    assert reports.open_report("web1") is not None
    servers.remove("web1", actor=None)
    assert history.of("web1").scans == ()
    servers.add(WEB1, actor=None)
    assert reports.open_report("web1") is None
    # Its first scan resolves what the old one left open: that is not its own news.
    looks.add("web1", LookAction.COLLECTED)
    reports.save(report())
    [scan] = history.of("web1").scans
    assert scan.changes == ()


def test_the_stored_report_is_what_the_last_scan_found(reports):
    assert reports.open_report("web1") is None
    unknown = Unknown("dpkg", Reason.TIMED_OUT, "after 5 s")
    found = report(BASH, checks=[check(Status.VULNERABLE)], unknowns=[unknown])
    reports.save(found)
    stored, judged = reports.open_report("web1")
    assert stored == found and judged.tzinfo is not None
    reports.save(report())
    stored, _ = reports.open_report("web1")
    assert stored.status is Status.OK


def test_a_scheduled_scan_records_what_it_did_and_the_kind_of_the_reason_only(
    scanner, looks, history, postgres
):
    scanner.looks = looks
    latest = {"web1": None}
    scanner.snapshots.latest.side_effect = latest.get
    asyncio.run(scanner.refresh(["web1"]))
    latest["web1"] = Snapshot("web1", AT)
    scanner.collector.changed_since.return_value = None
    asyncio.run(scanner.refresh(["web1"]))
    change = ServerChange(ServerChangeKind.NOT_CONFIRMED, "kim from 192.0.2.9")
    scanner.collector.changed_since.return_value = change
    asyncio.run(scanner.refresh(["web1"]))
    # A person's own scan is not a scheduled one.
    asyncio.run(scanner.scan(["web1"]))
    assert [(s.action, s.reason) for s in history.of("web1").scans] == [
        (LookAction.COLLECTED, ServerChangeKind.NOT_CONFIRMED),
        (LookAction.KEPT, None),
        (LookAction.COLLECTED, None),
    ]
    with psycopg.connect(postgres.owner_url) as owner:
        rows = owner.execute("SELECT to_jsonb(l)::text FROM server_looks l").fetchall()
    assert "192.0.2.9" not in str(rows) and "kim" not in str(rows)


def test_judging_again_without_connecting_is_recorded(servers, reports, looks, history):
    scanner = create_autospec(Scanner, instance=True)
    scanner.reevaluate.return_value = [report(BASH)]
    scan = ScheduledScan(servers, scanner, reports, looks=looks)
    asyncio.run(scan.run(["console"], collect=False))
    [only] = history.of("web1").scans
    assert only.action is LookAction.JUDGED
    assert [c.kind for c in only.changes] == [HistoryChangeKind.VULNERABILITY]


@pytest.mark.parametrize(
    "change", ["UPDATE server_looks SET action = 'kept'", "DELETE FROM server_looks"]
)
def test_the_app_can_only_add_to_the_record(looks, database, change):
    with pytest.raises(psycopg.errors.InsufficientPrivilege), database.transaction() as connection:
        connection.execute(change)
