import asyncio
from datetime import UTC, datetime, timedelta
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
from agent.results import (
    CheckResult,
    Finding,
    FixStatus,
    ServerReport,
    Status,
    Unknown,
    UnknownReason,
)
from agent.scan import (
    ChatDelivery,
    NoRecipientError,
    ReportStore,
    Scanner,
    ScheduledScan,
    Suppression,
    SuppressionStore,
    SuppressionTarget,
    scheduled_scan,
)

AT = datetime(2026, 12, 15, 3, 0, tzinfo=UTC)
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
    scanner.refresh.return_value = scanner.reevaluate.return_value = [
        ServerReport("db1"),
        ServerReport("web1"),
    ]
    reports = create_autospec(ReportStore, instance=True)
    reports.only_new.side_effect = lambda report, suppressions: report
    return ScheduledScan(servers, scanner, reports)


def test_alert_is_sent_before_results_are_saved(scan, send_all):
    send_all.side_effect = lambda *_: scan.reports.save.assert_not_called()
    reports = asyncio.run(scan.run(["email", "slack"]))

    scan.scanner.refresh.assert_awaited_once_with(["db1", "web1"])
    send_all.assert_awaited_once_with(["email", "slack"], ALERT)
    assert [call.args[0] for call in scan.reports.save.call_args_list] == reports


def test_advisories_only_judges_stored_snapshots(scan, send_all):
    """OPS-01: new vulnerability data is reported without connecting to any server."""
    asyncio.run(scan.run(["email"], collect=False))
    scan.scanner.reevaluate.assert_awaited_once_with(["db1", "web1"])
    scan.scanner.refresh.assert_not_awaited()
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
    scan.scanner.refresh.side_effect = OSError("web1.internal: secret")
    with pytest.raises(OSError):
        asyncio.run(scan.run(["email"]))
    send_all.assert_awaited_once_with(["email"], Notification("Scheduled scan failed", "OSError"))
    scan.reports.save.assert_not_called()


def test_each_channel_is_recorded_with_what_was_told(scan, send_all, build_alert):
    """Whether each channel got the alert, and about which results, by key (#58)."""
    finding = Finding("web1", "CVE-2024-6387", "Debian:12", "openssh-server", "1", FixStatus.NONE)
    unreachable = Unknown("db1", UnknownReason.HOST_KEY_MISMATCH)
    scan.scanner.refresh.return_value = [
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


def test_suppressions_reach_the_alert_but_results_are_saved_whole(scan, send_all):
    """Suppressions decide what is new, while every result is saved (AGT-04)."""
    suppression = Suppression(
        1, SuppressionTarget.ADVISORY, "CVE-1", "why", ("web1",), 1, AT, AT + timedelta(days=30)
    )
    scan.suppressions = create_autospec(SuppressionStore, instance=True)
    scan.suppressions.for_server.side_effect = lambda server: (
        [suppression] if server == "web1" else []
    )
    reports = asyncio.run(scan.run(["email"]))

    assert [call.args for call in scan.reports.only_new.call_args_list] == [
        (reports[0], []),
        (reports[1], [suppression]),
    ]
    assert [call.args[0] for call in scan.reports.save.call_args_list] == reports


def test_results_are_saved_even_if_the_log_cannot_be_written(scan, send_all):
    """The alert went out: saving anyway keeps the next scan from sending it again."""
    scan.notifications = create_autospec(NotificationLog, instance=True)
    scan.notifications.record.side_effect = RuntimeError("no partition")
    with pytest.raises(RuntimeError):
        asyncio.run(scan.run(["email"]))
    assert send_all.await_count == 1
    assert scan.reports.save.call_count == 2


def test_server_that_cannot_be_saved_does_not_stop_the_others(scan, send_all):
    """The rest are saved, and the failure is reported without details (OPS-01)."""
    scan.reports.save.side_effect = [RuntimeError("db1 at 10.0.0.9"), None]
    with pytest.raises(RuntimeError):
        asyncio.run(scan.run(["email"]))
    assert scan.reports.save.call_count == 2
    failure = send_all.await_args_list[-1].args[1]
    assert failure == Notification("Scheduled scan failed", "RuntimeError")


def test_new_results_are_posted_in_the_chat_before_the_channels(scan, send_all):
    """WEB-02: what the alert tells, without OK checks and servers with nothing to tell."""
    finding = Finding("web1", "CVE-2024-6387", "Debian:12", "openssh-server", "1", FixStatus.NONE)
    fixed = CheckResult("db1", "ports", Status.OK, version=2)
    scan.scanner.refresh.return_value = [
        ServerReport("web1", (finding,), (CheckResult("web1", "ports", Status.OK, version=2),)),
        ServerReport("db1", check_results=(fixed,)),
    ]
    scan.chat = create_autospec(ChatDelivery, instance=True)
    send_all.side_effect = lambda *_: scan.chat.deliver.assert_awaited_once()

    asyncio.run(scan.run(["email"]))

    scan.chat.deliver.assert_awaited_once_with([ServerReport("web1", (finding,))])
    send_all.assert_awaited_once()


def test_nothing_is_posted_without_new_results(scan, build_alert):
    build_alert.return_value = None
    scan.chat = create_autospec(ChatDelivery, instance=True)
    asyncio.run(scan.run([]))
    scan.chat.deliver.assert_not_awaited()


def test_a_post_that_fails_stops_the_scan_so_the_next_posts_again(scan, send_all):
    """The results are not saved and no channel is told the results: the next scan tells both."""
    scan.chat = create_autospec(ChatDelivery, instance=True)
    scan.chat.deliver.side_effect = OSError("database down")
    with pytest.raises(OSError):
        asyncio.run(scan.run(["email"]))
    scan.reports.save.assert_not_called()
    send_all.assert_awaited_once_with(["email"], Notification("Scheduled scan failed", "OSError"))
    scan.chat.failed.assert_awaited_once_with("OSError")


def test_without_channels_the_chat_alone_tells_the_results(scan, send_all):
    """OPS-01, WEB-02: no channel is needed while someone can read the chat."""
    scan.chat = create_autospec(ChatDelivery, instance=True)
    scan.chat.can_post.return_value = True
    reports = asyncio.run(scan.run([]))
    scan.chat.deliver.assert_awaited_once()
    send_all.assert_not_awaited()
    assert [call.args[0] for call in scan.reports.save.call_args_list] == reports


def test_without_channels_a_failure_is_posted_in_the_chat_alone(scan, send_all):
    scan.scanner.refresh.side_effect = OSError("down")
    scan.chat = create_autospec(ChatDelivery, instance=True)
    scan.chat.can_post.return_value = True
    with pytest.raises(OSError):
        asyncio.run(scan.run([]))
    scan.chat.failed.assert_awaited_once_with("OSError")
    send_all.assert_not_awaited()


@pytest.mark.parametrize("chat", [False, True])
def test_without_channels_or_anyone_to_post_to_it_does_not_scan(scan, send_all, chat):
    """Results nobody heard of would be saved as told, and never told."""
    if chat:
        scan.chat = create_autospec(ChatDelivery, instance=True)
        scan.chat.can_post.return_value = False
    with pytest.raises(NoRecipientError, match="choose a notification channel"):
        asyncio.run(scan.run([], collect=False))
    scan.scanner.refresh.assert_not_awaited()
    scan.scanner.reevaluate.assert_not_awaited()
    scan.reports.save.assert_not_called()
    send_all.assert_not_awaited()
    if chat:
        scan.chat.deliver.assert_not_awaited()
        scan.chat.failed.assert_not_awaited()


def test_a_failed_scan_is_posted_without_details(scan, send_all):
    """WEB-02: the error's type only. A failing post does not keep the channels from being told."""
    scan.scanner.refresh.side_effect = OSError("web1.internal: secret")
    scan.chat = create_autospec(ChatDelivery, instance=True)
    scan.chat.failed.side_effect = RuntimeError("cannot post")
    with pytest.raises(OSError):
        asyncio.run(scan.run(["email"]))
    scan.chat.failed.assert_awaited_once_with("OSError")
    send_all.assert_awaited_once_with(["email"], Notification("Scheduled scan failed", "OSError"))
