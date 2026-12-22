import asyncio
from datetime import UTC, datetime, timedelta
from unittest.mock import create_autospec

import pytest

from agent.access import RootRequest
from agent.advisories import AdvisoryError
from agent.checks import Author, Check
from agent.packages import Inventory, Package
from agent.results import (
    CheckResult,
    Finding,
    FixStatus,
    ServerReport,
    Status,
    SuppressedResult,
    UnknownReason,
    format_report,
)
from agent.scan import SuppressionStore
from agent.servers import ServerError
from agent.snapshots import ServerChange, ServerChangeKind, Snapshot
from agent.storage import DatabaseError

COLLECTED_AT = datetime(2026, 12, 15, 3, 0, tzinfo=UTC)

DRAFT = Check("ports", "source", Author.MODEL, version=2)
OPENSSH = Package("Debian:12", "openssh", "1:9.2p1-2+deb12u2")
REQUESTS = Package("PyPI", "requests", "2.19.0", "/srv/app")


def reasons(report):
    return [unknown.reason for unknown in report.unknowns]


def test_unknown_server_is_rejected_before_any_connection(scanner):
    for work in (
        lambda: asyncio.run(scanner.scan(["web1", "10.0.0.1"])),
        lambda: asyncio.run(scanner.reevaluate(["web1", "10.0.0.1"])),
        lambda: scanner.run_check(DRAFT, "10.0.0.1"),
    ):
        with pytest.raises(ServerError, match="10.0.0.1"):
            work()
    scanner.collector.collect.assert_not_called()


def test_scan_keeps_the_snapshots_and_matches_their_ecosystems(scanner):
    found = {"web1": Inventory((OPENSSH,)), "db1": Inventory((REQUESTS,))}
    scanner.collector.collect.side_effect = lambda server, scheduled: Snapshot(
        server.name, COLLECTED_AT, inventory=found[server.name]
    )

    reports = asyncio.run(scanner.scan(["web1", "db1"], scheduled=True))

    assert [call.kwargs for call in scanner.collector.collect.call_args_list] == [
        {"scheduled": True}
    ] * 2
    saved = [call.args[0].server for call in scanner.snapshots.save.call_args_list]
    assert saved == ["web1", "db1"]
    scanner.updater.update.assert_awaited_once_with({"Debian:12", "PyPI"})
    assert [(r.server, r.collected_at) for r in reports] == [
        ("web1", COLLECTED_AT),
        ("db1", COLLECTED_AT),
    ]
    scanner.evaluator.matcher.match.assert_called_with("db1", found["db1"])


def test_an_administrators_scan_collects_a_server_that_is_still_trusted(scanner):
    """#209: it shows the server as it is now, whatever its latest snapshot is worth."""
    scanner.snapshots.latest.return_value = Snapshot("web1", COLLECTED_AT)
    scanner.collector.changed_since.return_value = None
    scanner.collector.collect.side_effect = lambda server, scheduled: Snapshot(
        server.name, COLLECTED_AT, inventory=Inventory((OPENSSH,))
    )

    snapshot = asyncio.run(scanner.collect_now("web1"))
    [collected] = scanner.collector.collect.call_args_list
    # Not a scheduled one: a file allowed for once is read as root (SRV-05).
    assert collected.args[0].name == "web1" and collected.kwargs == {"scheduled": False}
    scanner.collector.changed_since.assert_not_called()
    scanner.snapshots.save.assert_called_once_with(snapshot)

    report = asyncio.run(scanner.judge(snapshot))
    scanner.updater.update.assert_awaited_once_with({"Debian:12"})
    assert (report.server, report.collected_at) == ("web1", COLLECTED_AT)
    with pytest.raises(ServerError):
        asyncio.run(scanner.collect_now("10.0.0.1"))


def test_outdated_advisories_make_every_report_unknown(scanner):
    scanner.updater.update.side_effect = AdvisoryError("download failed")
    reports = asyncio.run(scanner.scan(["web1", "db1"]))
    assert [reasons(r) for r in reports] == [[UnknownReason.ADVISORIES_OUTDATED]] * 2


def test_reevaluating_never_connects(scanner):
    """CHK-06: when only the vulnerability data changed, the stored snapshots are judged again."""
    stored = Snapshot("web1", COLLECTED_AT, inventory=Inventory((OPENSSH,)))
    scanner.snapshots.latest.side_effect = lambda name: stored if name == "web1" else None

    web1, db1 = asyncio.run(scanner.reevaluate(["web1", "db1"]))

    scanner.collector.collect.assert_not_called()
    scanner.updater.update.assert_awaited_once_with({"Debian:12"})
    assert (web1.server, web1.collected_at, reasons(web1)) == ("web1", COLLECTED_AT, [])
    assert (db1.server, reasons(db1)) == ("db1", [UnknownReason.NOT_COLLECTED])


def test_draft_runs_on_the_latest_snapshot_without_connecting(scanner):
    """SRV-04: trying a draft needs no activation, because it never reaches the server."""
    stored = Snapshot("web1", COLLECTED_AT)
    scanner.snapshots.latest.return_value = stored
    verdict = CheckResult("web1", "ports", Status.VULNERABLE, version=2)
    scanner.language.evaluate.return_value = verdict

    assert scanner.run_check(DRAFT, "web1") == verdict

    scanner.language.evaluate.assert_called_once_with(DRAFT, stored)
    scanner.collector.collect.assert_not_called()


def test_check_on_a_server_never_collected_is_unknown(scanner):
    result = scanner.run_check(DRAFT, "web1")
    assert (result.status, result.unknown.reason) == (Status.UNKNOWN, UnknownReason.NOT_COLLECTED)
    assert result.version == 2
    scanner.collector.collect.assert_not_called()


def test_report_of_one_check_says_it_is_of_that_check_alone(scanner):
    """CHK-04: a check that passes does not make its server safe."""
    scanner.snapshots.latest.return_value = Snapshot("web1", COLLECTED_AT)
    verdict = CheckResult("web1", "ports", Status.OK, version=2)
    scanner.language.evaluate.return_value = verdict

    report = scanner.check_report(DRAFT, "web1")

    assert (report.check_results, report.only_checks) == ((verdict,), True)
    assert report.collected_at == COLLECTED_AT
    assert format_report(report).splitlines()[0] == (
        "web1: only this check was run, so this is not a verdict on the server"
        f" (snapshot taken {COLLECTED_AT:%Y-%m-%d %H:%M} UTC)"
    )
    scanner.snapshots.latest.return_value = None
    assert scanner.check_report(DRAFT, "web1").only_checks


def test_reports_people_ask_for_tell_what_is_suppressed(scanner):
    """AGT-04: apart from the verdicts, which stay. Scheduled scans leave it out themselves."""
    until = COLLECTED_AT + timedelta(days=30)
    cve = SuppressedResult("advisory", "CVE-1", until, "Accepted risk", "jina")
    ports = SuppressedResult("check", "ports", until, "Firewall", "jina")
    gone = SuppressedResult("advisory", "CVE-2", until, "Accepted risk", "jina")
    scanner.suppressions = create_autospec(SuppressionStore, instance=True)
    scanner.suppressions.notes_for.side_effect = {"web1": [cve, gone, ports], "db1": []}.get
    scanner.suppressions.with_lowered.side_effect = lambda report: report
    scanner.evaluator.matcher.match.side_effect = lambda server, found: ServerReport(
        server, (Finding(server, "CVE-1", "Debian:12", "openssh", "1", FixStatus.NONE),)
    )

    web1, db1 = asyncio.run(scanner.scan(["web1", "db1"]))

    assert (web1.status, web1.suppressed) == (Status.VULNERABLE, (cve,))
    assert [finding.advisory_id for finding in web1.findings] == ["CVE-1"]
    assert db1.suppressed == ()

    scanner.snapshots.latest.return_value = Snapshot("web1", COLLECTED_AT)
    scanner.language.evaluate.return_value = CheckResult("web1", "ports", Status.VULNERABLE)
    assert scanner.check_report(DRAFT, "web1").suppressed == (ports,)
    scanner.language.evaluate.return_value = CheckResult("web1", "ports", Status.OK)
    assert scanner.check_report(DRAFT, "web1").suppressed == ()
    assert [report.suppressed for report in asyncio.run(scanner.reevaluate(["web1"]))] == [()]


def test_server_named_twice_is_collected_once(scanner):
    reports = asyncio.run(scanner.scan(["web1", "web1"]))
    assert [report.server for report in reports] == ["web1"]
    assert scanner.collector.collect.await_count == 1


def test_root_requests_come_from_the_latest_snapshot(scanner):
    """SRV-05: a server never collected has nothing to ask about."""
    assert scanner.root_requests("web1") == []
    snapshot = Snapshot("web1", COLLECTED_AT)
    request = RootRequest("web1", "sshd.password_authentication", "/etc/ssh/sshd_config")
    scanner.snapshots.latest.return_value = snapshot
    scanner.collector.root_requests.return_value = [request]

    assert scanner.root_requests("web1") == [request]
    scanner.collector.root_requests.assert_called_once_with(snapshot)


def test_refresh_collects_only_servers_whose_snapshot_is_not_trusted(scanner):
    """OPS-01, CHK-06: web1 shows no sign of change and is judged on its snapshot; db1 had a
    login and is collected again. Both are matched against the latest data."""
    kept = {
        "web1": Snapshot("web1", COLLECTED_AT, inventory=Inventory((OPENSSH,))),
        "db1": Snapshot("db1", COLLECTED_AT),
    }
    scanner.snapshots.latest.side_effect = kept.get
    scanner.collector.changed_since.side_effect = lambda server, snapshot: (
        None if server.name == "web1" else ServerChange(ServerChangeKind.SHELL_LOGIN)
    )
    new = datetime(2026, 12, 15, 6, 0, tzinfo=UTC)
    scanner.collector.collect.side_effect = lambda server, scheduled: Snapshot(
        server.name, new, inventory=Inventory((REQUESTS,))
    )

    reports = asyncio.run(scanner.refresh(["web1", "db1"]))

    scanner.collector.collect.assert_called_once()
    assert scanner.collector.collect.call_args.args[0].name == "db1"
    assert scanner.collector.collect.call_args.kwargs == {"scheduled": True}
    assert [call.args[0].server for call in scanner.snapshots.save.call_args_list] == ["db1"]
    assert [(r.server, r.collected_at) for r in reports] == [("web1", COLLECTED_AT), ("db1", new)]
    scanner.updater.update.assert_awaited_once_with({"Debian:12", "PyPI"})


def test_refresh_collects_a_server_never_collected(scanner):
    asyncio.run(scanner.refresh(["web1"]))
    scanner.collector.changed_since.assert_not_called()
    scanner.collector.collect.assert_called_once()
    scanner.snapshots.save.assert_called_once()


def test_refresh_rejects_an_unknown_server_before_any_connection(scanner):
    with pytest.raises(ServerError):
        asyncio.run(scanner.refresh(["web1", "nope"]))
    scanner.collector.changed_since.assert_not_called()
    scanner.collector.collect.assert_not_called()


BROKEN = OverflowError("web1 said 99999999999999999999")


def failed(report):
    """What the report of a server that broke the scan says. Never the message of the error."""
    return [(u.subject, u.reason, u.detail) for u in report.unknowns]


@pytest.mark.parametrize("work", ["scan", "refresh"])
def test_a_server_that_cannot_be_collected_is_unknown_and_the_others_are_scanned(scanner, work):
    """OPS-01, SEC-06: an error nobody expected ends one server, not the scan."""

    def collect(server, scheduled):
        if server.name == "web1":
            raise BROKEN
        return Snapshot(server.name, COLLECTED_AT)

    scanner.collector.collect.side_effect = collect
    web1, db1 = asyncio.run(getattr(scanner, work)(["web1", "db1"]))
    assert failed(web1) == [("snapshot", UnknownReason.COLLECTION_FAILED, "OverflowError")]
    assert (web1.status, db1.unknowns) == (Status.UNKNOWN, ())
    # That it failed is kept, as for a server that cannot be reached.
    saved = [call.args[0] for call in scanner.snapshots.save.call_args_list]
    assert sorted(snapshot.server for snapshot in saved) == ["db1", "web1"]


@pytest.mark.parametrize("work", ["scan", "refresh"])
def test_a_snapshot_the_database_refuses_makes_only_its_server_unknown(scanner, work):
    def save(snapshot):
        if snapshot.server == "web1" and not snapshot.inventory.unknowns:
            raise BROKEN

    scanner.snapshots.save.side_effect = save
    web1, db1 = asyncio.run(getattr(scanner, work)(["web1", "db1"]))
    assert failed(web1) == [("snapshot", UnknownReason.COLLECTION_FAILED, "OverflowError")]
    assert db1.unknowns == ()


@pytest.mark.parametrize("work", ["scan", "refresh", "reevaluate"])
def test_a_snapshot_that_cannot_be_judged_makes_only_its_server_unknown(scanner, work):
    judge = scanner.evaluator.matcher.match.side_effect

    def match(server, inventory):
        if server == "web1":
            raise BROKEN
        return judge(server, inventory)

    scanner.evaluator.matcher.match.side_effect = match
    scanner.snapshots.latest.side_effect = lambda name: Snapshot(name, COLLECTED_AT)
    scanner.collector.changed_since.return_value = None
    web1, db1 = asyncio.run(getattr(scanner, work)(["web1", "db1"]))
    assert failed(web1) == [("verdicts", UnknownReason.CHECK_FAILED, "OverflowError")]
    assert (web1.collected_at, db1.unknowns) == (COLLECTED_AT, ())


def test_a_server_whose_change_cannot_be_told_is_collected_again(scanner):
    """CHK-06: what cannot be confirmed is not trusted, whatever the reason."""
    scanner.snapshots.latest.side_effect = lambda name: Snapshot(name, COLLECTED_AT)
    scanner.collector.changed_since.side_effect = BROKEN
    asyncio.run(scanner.refresh(["web1"]))
    scanner.collector.collect.assert_called_once()


def test_a_database_that_is_down_ends_the_scan(scanner):
    """Nothing could be kept or told, so it is a failure of the scan and not of a server."""
    scanner.snapshots.save.side_effect = DatabaseError("Could not connect to the database")
    with pytest.raises(DatabaseError):
        asyncio.run(scanner.scan(["web1", "db1"]))


def test_only_a_few_servers_are_connected_to_at_a_time(scanner, monkeypatch):
    """OPS-01: with hundreds registered, one scan does not open all connections at once."""
    monkeypatch.setattr("agent.scan.scanner.MOST_AT_ONCE", 1)
    at_once = []
    running = 0

    async def collect(server, scheduled):
        nonlocal running
        running += 1
        at_once.append(running)
        await asyncio.sleep(0.01)
        running -= 1
        return Snapshot(server.name, COLLECTED_AT)

    scanner.collector.collect.side_effect = collect
    for work in (scanner.scan, scanner.refresh):
        assert [r.server for r in asyncio.run(work(["web1", "db1"]))] == ["web1", "db1"]
    assert at_once == [1, 1, 1, 1]
