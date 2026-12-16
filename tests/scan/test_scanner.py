import asyncio
from datetime import UTC, datetime

import pytest

from agent.access import RootRequest
from agent.advisories import AdvisoryError
from agent.checks import Author, Check
from agent.packages import Inventory, Package
from agent.results import CheckResult, Status, UnknownReason
from agent.servers import ServerError
from agent.snapshots import Snapshot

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
