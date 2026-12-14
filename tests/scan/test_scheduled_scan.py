import asyncio
from unittest.mock import AsyncMock, create_autospec

import pytest

from agent.checks import Author, Check, CheckStore
from agent.notify import Notification, NotificationError
from agent.results import CheckResult, ServerReport, Status, UnknownReason
from agent.scan import ReportStore, ScheduledScan, scheduled_scan

ALERT = Notification("1 new vulnerability", "web1: CVE-2024-6387")


@pytest.fixture
def send_all(monkeypatch):
    sender = AsyncMock()
    monkeypatch.setattr(scheduled_scan, "send_all", sender)
    return sender


@pytest.fixture
def build_alert(monkeypatch):
    builder = create_autospec(scheduled_scan.build_alert, return_value=ALERT)
    monkeypatch.setattr(scheduled_scan, "build_alert", builder)
    return builder


@pytest.fixture
def scan(servers, scanner, monkeypatch, send_all, build_alert):
    checks = create_autospec(CheckStore, instance=True)
    checks.scheduled.return_value = []
    reports = create_autospec(ReportStore, instance=True)
    reports.only_new.side_effect = lambda report: report
    found = [ServerReport("db1"), ServerReport("web1")]
    monkeypatch.setattr(scanner, "scan", AsyncMock(return_value=found))
    return ScheduledScan(servers, checks, scanner, reports)


def test_alert_is_sent_before_results_are_saved(scan, send_all):
    send_all.side_effect = lambda *_: scan.reports.save.assert_not_called()
    reports = asyncio.run(scan.run(["email", "slack"]))

    scan.scanner.scan.assert_awaited_once_with(["db1", "web1"], scheduled=True)
    send_all.assert_awaited_once_with(["email", "slack"], ALERT)
    assert [call.args[0] for call in scan.reports.save.call_args_list] == reports


def test_nothing_is_sent_without_new_results(scan, send_all, build_alert):
    build_alert.return_value = None
    asyncio.run(scan.run(["email"]))
    send_all.assert_not_awaited()
    assert scan.reports.save.call_count == 2


def test_results_are_reported_again_if_sending_failed(scan, send_all):
    send_all.side_effect = NotificationError
    with pytest.raises(NotificationError):
        asyncio.run(scan.run(["email"]))
    scan.reports.save.assert_not_called()


def test_failed_scan_is_reported_without_details(scan, send_all):
    scan.scanner.scan.side_effect = OSError("web1.internal: secret")
    with pytest.raises(OSError):
        asyncio.run(scan.run(["email"]))
    send_all.assert_awaited_once_with(["email"], Notification("Scheduled scan failed", "OSError"))
    scan.reports.save.assert_not_called()


def test_scheduled_checks_run_only_on_registered_and_approved_servers(scan):
    check = Check("ports", "source", Author.MODEL)
    scan.checks.scheduled.return_value = [(check, "web1"), (check, "db1"), (check, "removed")]
    scan.scanner.approvals.is_approved.side_effect = lambda server: server.name == "web1"
    ok = CheckResult("web1", "ports", Status.OK)
    scan.scanner.language.evaluate.return_value = ok

    db1, web1 = asyncio.run(scan.run(["email"]))

    assert web1.check_results == (ok,)
    [result] = db1.check_results
    assert (result.status, result.unknown.reason) == (Status.UNKNOWN, UnknownReason.NOT_APPROVED)
