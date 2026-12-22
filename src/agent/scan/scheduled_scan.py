import asyncio
import logging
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
from agent.scan.alert import build_alert, told_reports
from agent.scan.chat_delivery import ChatDelivery
from agent.scan.look_action import LookAction
from agent.scan.no_recipient_error import NoRecipientError
from agent.scan.report_store import ReportStore
from agent.scan.scanner import Scanner
from agent.scan.server_look_log import ServerLookLog
from agent.scan.suppression import Suppression
from agent.scan.suppression_store import SuppressionStore
from agent.servers import ServerStore

logger = logging.getLogger(__name__)


class ScheduledScan:
    """One unattended scan of all servers (OPS-01).

    ScanTimer starts it in the web process every interval; `vuln-agent scheduled-scan` runs it once.
    A server is collected again only when its latest snapshot is no longer trusted (CHK-06).

    With a notification log, every notification is recorded channel by channel, whether it
    arrived or not, with the results it told about (#58). With suppressions, what an administrator
    suppressed is saved like any result but left out of the alert (AGT-04).

    With a chat delivery, what the alert tells, and a failure, are also posted in the chat
    (WEB-02). They are posted before the channels are sent to: a post that fails stops the scan
    like any failure, and the next scan posts and sends again. Without channels, the chat alone
    tells the results.
    """

    def __init__(
        self,
        servers: ServerStore,
        scanner: Scanner,
        reports: ReportStore,
        notifications: NotificationLog | None = None,
        suppressions: SuppressionStore | None = None,
        chat: ChatDelivery | None = None,
        looks: ServerLookLog | None = None,
    ) -> None:
        self.servers = servers
        self.scanner = scanner
        self.reports = reports
        self.notifications = notifications
        self.suppressions = suppressions
        self.chat = chat
        self.looks = looks

    async def run(self, channels: Iterable[str], *, collect: bool = True) -> list[ServerReport]:
        """Report what is new on every server.

        With `collect` off, only the vulnerability data is updated and the latest snapshots are
        evaluated again, without connecting to any server (OPS-01, CHK-06).

        Without anyone to tell (`can_tell`), it raises NoRecipientError before it scans: results
        nobody heard of would be saved as told.
        """
        channels = list(channels)
        if not self.can_tell(channels):
            raise NoRecipientError(
                "Nobody would hear of the results: choose a notification channel, or have an"
                " approved user receive them in the chat's main conversation"
            )
        try:
            names = [server.name for server in await asyncio.to_thread(self.servers.all)]
            if collect:
                reports = await self.scanner.refresh(names)
            else:
                for name in names if self.looks is not None else ():
                    await asyncio.to_thread(self.looks.add, name, LookAction.JUDGED)
                reports = await self.scanner.reevaluate(names)
            new = await self._posted(reports)
        except Exception as error:
            await self._failed(channels, error)
            raise
        unrecorded = await self._sent(channels, new)
        unsaved = await asyncio.to_thread(self._saved, reports)
        if unsaved is not None:
            await self._failed(channels, unsaved)
            raise unsaved
        if unrecorded is not None:
            raise unrecorded
        return reports

    async def tell(self, reports: Sequence[ServerReport], channels: Iterable[str]) -> None:
        """Tell what is new in reports collected apart from the schedule, and save them, as a
        scheduled scan does with its own (#209).

        For the scan an administrator started, who sees how it ended: a failure is raised and told
        to nobody else. Results that could not be told are not saved, so the next scan tells them.
        """
        new = await self._posted(reports)
        unrecorded = await self._sent(list(channels), new)
        unsaved = await asyncio.to_thread(self._saved, reports)
        if (error := unsaved or unrecorded) is not None:
            raise error

    async def _posted(self, reports: Sequence[ServerReport]) -> list[ServerReport]:
        """What is new in the reports, once it is posted in the chat."""
        new = await asyncio.to_thread(self._new, reports)
        if build_alert(new) is not None and self.chat is not None:
            await self.chat.deliver(told_reports(new))
        return new

    def _new(self, reports: Iterable[ServerReport]) -> list[ServerReport]:
        new = [self.reports.only_new(r, self._suppressions(r.server)) for r in reports]
        if self.suppressions is not None:
            new = [self.suppressions.with_lowered(report) for report in new]
        return new

    async def _sent(self, channels: list[str], new: Sequence[ServerReport]) -> Exception | None:
        """Send what is new to the channels. Returns the error if it could not be recorded.

        The alert went out: a log that cannot be written must not keep the results unsaved, or
        every later scan would send the same alert again.
        """
        alert = build_alert(new)
        if alert is None:
            return None
        items = _items(new)
        deliveries = await self._deliver(channels, alert, items)
        try:
            await asyncio.to_thread(self._record, deliveries, items)
        except Exception as error:  # noqa: BLE001 - raised by the caller once results are saved.
            return error
        return None

    def _saved(self, reports: Iterable[ServerReport]) -> Exception | None:
        """Save the results. Returns the first error, if any.

        Call it after the alert went out: if sending fails, the next scan reports the results
        again. One server that cannot be saved does not keep the others from being saved (OPS-01).
        """
        unsaved = None
        for report in reports:
            try:
                self.reports.save(report)
            except Exception as error:  # noqa: BLE001 - told and raised by the caller.
                unsaved = unsaved or error
        return unsaved

    def can_tell(self, channels: Sequence[str]) -> bool:
        """Whether anyone would hear of the results: a channel, or someone to post to in the chat."""
        return bool(channels) or (self.chat is not None and self.chat.can_post())

    def _suppressions(self, server: str) -> list[Suppression]:
        return [] if self.suppressions is None else self.suppressions.for_server(server)

    async def _failed(self, channels: list[str], error: Exception) -> None:
        # Only the type: the message may contain addresses or secrets.
        cause = type(error).__name__
        if self.chat is not None:
            try:
                await self.chat.failed(cause)
            except Exception as posting:  # noqa: BLE001 - the channels are still told.
                logger.warning(
                    "Could not post the failure in the chat (%s)", type(posting).__name__
                )
        notice = Notification("Scheduled scan failed", cause)
        await asyncio.to_thread(self._record, await self._deliver(channels, notice))

    async def _deliver(
        self,
        channels: list[str],
        notification: Notification,
        items: Sequence[NotificationItem] = (),
    ) -> list[Delivery]:
        """Send to every channel. A failure is recorded and raised as NotificationError."""
        if not channels:
            return []
        try:
            return await send_all(channels, notification)
        except NotificationError as error:
            await asyncio.to_thread(self._record, error.deliveries, items)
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
