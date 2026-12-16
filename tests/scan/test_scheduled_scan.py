import asyncio
from unittest.mock import AsyncMock, create_autospec

import pytest

from agent.notify import (
    Delivery,
    Notification,
    NotificationError,
    NotificationItem,
    NotificationItemKind,
    NotificationLog,
)
from agent.results import Finding, FixStatus, ServerReport, Unknown, UnknownReason
from agent.scan import ReportStore, Scanner, ScheduledScan, scheduled_scan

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
def scan(servers, send_all, build_alert):
    scanner = create_autospec(Scanner, instance=True)
    scanner.scan.return_value = scanner.reevaluate.return_value = [
        ServerReport("db1"),
        ServerReport("web1"),
    ]
    reports = create_autospec(ReportStore, instance=True)
    reports.only_new.side_effect = lambda report: report
    return ScheduledScan(servers, scanner, reports)


def test_alert_is_sent_before_results_are_saved(scan, send_all):
    send_all.side_effect = lambda *_: scan.reports.save.assert_not_called()
    reports = asyncio.run(scan.run(["email", "slack"]))

    scan.scanner.scan.assert_awaited_once_with(["db1", "web1"], scheduled=True)
    send_all.assert_awaited_once_with(["email", "slack"], ALERT)
    assert [call.args[0] for call in scan.reports.save.call_args_list] == reports


def test_advisories_only_judges_stored_snapshots(scan, send_all):
    """OPS-01: new vulnerability data is reported without connecting to any server."""
    asyncio.run(scan.run(["email"], collect=False))
    scan.scanner.reevaluate.assert_awaited_once_with(["db1", "web1"])
    scan.scanner.scan.assert_not_awaited()
    send_all.assert_awaited_once_with(["email"], ALERT)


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


def test_each_channel_is_recorded_with_what_was_told(scan, send_all, build_alert):
    """Whether each channel got the alert, and about which results, by key (#58)."""
    finding = Finding("web1", "CVE-2024-6387", "Debian:12", "openssh-server", "1", FixStatus.NONE)
    unreachable = Unknown("db1", UnknownReason.HOST_KEY_MISMATCH)
    scan.scanner.scan.return_value = [
        ServerReport("db1", unknowns=(unreachable,)),
        ServerReport("web1", (finding,)),
    ]
    scan.notifications = create_autospec(NotificationLog, instance=True)
    send_all.return_value = [Delivery("email"), Delivery("slack")]

    asyncio.run(scan.run(["email", "slack"]))

    scan.notifications.record.assert_called_once_with(
        [Delivery("email"), Delivery("slack")],
        [
            NotificationItem("db1", NotificationItemKind.UNKNOWN, "db1 host_key_mismatch"),
            NotificationItem(
                "web1", NotificationItemKind.FINDING, "CVE-2024-6387 Debian:12/openssh-server"
            ),
        ],
    )


def test_failed_deliveries_are_recorded_too(scan, send_all):
    scan.notifications = create_autospec(NotificationLog, instance=True)
    deliveries = (Delivery("email"), Delivery("slack", "NotificationError"))
    send_all.side_effect = NotificationError("Slack delivery failed", deliveries=deliveries)
    with pytest.raises(NotificationError):
        asyncio.run(scan.run(["email", "slack"]))
    scan.notifications.record.assert_called_once_with(deliveries, [])
