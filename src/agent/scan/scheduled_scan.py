from collections.abc import Iterable, Sequence

from agent.notify import (
    Delivery,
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
from agent.scan.suppression import Suppression
from agent.scan.suppression_store import SuppressionStore
from agent.servers import ServerStore


class ScheduledScan:
    """One unattended scan of all servers (OPS-01).

    ScanTimer starts it in the web process every interval; `vuln-agent scheduled-scan` runs it once.
    A server is collected again only when its latest snapshot is no longer trusted (CHK-06).

    With a notification log, every notification is recorded channel by channel, whether it
    arrived or not, with the results it told about (#58). With suppressions, what an administrator
    suppressed is saved like any result but left out of the alert (AGT-04).
    """

    def __init__(
        self,
        servers: ServerStore,
        scanner: Scanner,
        reports: ReportStore,
        notifications: NotificationLog | None = None,
        suppressions: SuppressionStore | None = None,
    ) -> None:
        self.servers = servers
        self.scanner = scanner
        self.reports = reports
        self.notifications = notifications
        self.suppressions = suppressions

    async def run(self, channels: Iterable[str], *, collect: bool = True) -> list[ServerReport]:
        """Report what is new on every server.

        With `collect` off, only the vulnerability data is updated and the latest snapshots are
        evaluated again, without connecting to any server (OPS-01, CHK-06).
        """
        channels = list(channels)
        try:
            names = [server.name for server in self.servers.all()]
            if collect:
                reports = await self.scanner.refresh(names)
            else:
                reports = await self.scanner.reevaluate(names)
            new = [self.reports.only_new(r, self._suppressions(r.server)) for r in reports]
            alert = build_alert(new)
        except Exception as error:
            await self._failed(channels, error)
            raise
        unrecorded = None
        if alert is not None:
            items = _items(new)
            deliveries = await self._deliver(channels, alert, items)
            # The alert went out: a log that cannot be written must not keep the results unsaved,
            # or every later scan would send the same alert again.
            try:
                self._record(deliveries, items)
            except Exception as error:  # noqa: BLE001 - raised again once the results are saved.
                unrecorded = error
        # Save after the alert went out: if sending fails, the next scan reports the results again.
        # One server that cannot be saved does not keep the others from being saved (OPS-01).
        unsaved = None
        for report in reports:
            try:
                self.reports.save(report)
            except Exception as error:  # noqa: BLE001 - reported and raised below.
                unsaved = unsaved or error
        if unsaved is not None:
            await self._failed(channels, unsaved)
            raise unsaved
        if unrecorded is not None:
            raise unrecorded
        return reports

    def _suppressions(self, server: str) -> list[Suppression]:
        return [] if self.suppressions is None else self.suppressions.for_server(server)

    async def _failed(self, channels: list[str], error: Exception) -> None:
        # Only the type: the message may contain addresses or secrets.
        notice = Notification("Scheduled scan failed", type(error).__name__)
        self._record(await self._deliver(channels, notice))

    async def _deliver(
        self,
        channels: list[str],
        notification: Notification,
        items: Sequence[NotificationItem] = (),
    ) -> list[Delivery]:
        """Send to every channel. A failure is recorded and raised as NotificationError."""
        try:
            return await send_all(channels, notification)
        except NotificationError as error:
            self._record(error.deliveries, items)
            raise

    def _record(
        self, deliveries: Sequence[Delivery], items: Sequence[NotificationItem] = ()
    ) -> None:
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
