from collections.abc import Iterable, Sequence

from agent.notify import (
    Notification,
    NotificationError,
    NotificationItem,
    NotificationItemKind,
    NotificationLog,
    send_all,
)
from agent.results import ServerReport
from agent.scan.alert import build_alert
from agent.scan.report_store import ReportStore
from agent.scan.scanner import Scanner
from agent.servers import ServerStore


class ScheduledScan:
    """One unattended scan of all servers. A timer outside the agent starts it (OPS-01).

    With a notification log, every notification is recorded channel by channel, whether it
    arrived or not, with the results it told about (#58).
    """

    def __init__(
        self,
        servers: ServerStore,
        scanner: Scanner,
        reports: ReportStore,
        notifications: NotificationLog | None = None,
    ) -> None:
        self.servers = servers
        self.scanner = scanner
        self.reports = reports
        self.notifications = notifications

    async def run(self, channels: Iterable[str], *, collect: bool = True) -> list[ServerReport]:
        """Report what is new on every server.

        With `collect` off, only the vulnerability data is updated and the latest snapshots are
        evaluated again, without connecting to any server (OPS-01, CHK-06).
        """
        channels = list(channels)
        try:
            names = [server.name for server in self.servers.all()]
            if collect:
                reports = await self.scanner.scan(names, scheduled=True)
            else:
                reports = await self.scanner.reevaluate(names)
            new = [self.reports.only_new(report) for report in reports]
            alert = build_alert(new)
        except Exception as error:
            # Only the type: the message may contain addresses or secrets.
            await self._send(channels, Notification("Scheduled scan failed", type(error).__name__))
            raise
        if alert is not None:
            await self._send(channels, alert, _items(new))
        # Save after the alert went out: if sending fails, the next scan reports the results again.
        for report in reports:
            self.reports.save(report)
        return reports

    async def _send(
        self,
        channels: list[str],
        notification: Notification,
        items: Sequence[NotificationItem] = (),
    ) -> None:
        try:
            deliveries = await send_all(channels, notification)
        except NotificationError as error:
            if self.notifications is not None:
                self.notifications.record(error.deliveries, items)
            raise
        if self.notifications is not None:
            self.notifications.record(deliveries, items)


def _items(reports: Iterable[ServerReport]) -> list[NotificationItem]:
    """What the alert told, by key only (OPS-02)."""
    items = []
    for report in reports:
        for finding in report.findings:
            key = f"{finding.advisory_id} {finding.ecosystem}/{finding.package}"
            items.append(NotificationItem(report.server, NotificationItemKind.FINDING, key))
        for result in report.check_results:
            key = f"{result.check}@{result.version} {result.status}"
            items.append(NotificationItem(report.server, NotificationItemKind.CHECK, key))
        for unknown in report.unknowns:
            key = f"{unknown.subject} {unknown.reason.name.lower()}"
            items.append(NotificationItem(report.server, NotificationItemKind.UNKNOWN, key))
    return items
