from collections.abc import Iterable

from agent.notify import Notification, send_all
from agent.results import ServerReport
from agent.scan.alert import build_alert
from agent.scan.report_store import ReportStore
from agent.scan.scanner import Scanner
from agent.servers import ServerStore


class ScheduledScan:
    """One unattended scan of all servers. A timer outside the agent starts it (OPS-01)."""

    def __init__(self, servers: ServerStore, scanner: Scanner, reports: ReportStore) -> None:
        self.servers = servers
        self.scanner = scanner
        self.reports = reports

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
            alert = build_alert([self.reports.only_new(report) for report in reports])
        except Exception as error:
            # Only the type: the message may contain addresses or secrets.
            await send_all(channels, Notification("Scheduled scan failed", type(error).__name__))
            raise
        if alert is not None:
            await send_all(channels, alert)
        # Save after the alert went out: if sending fails, the next scan reports the results again.
        for report in reports:
            self.reports.save(report)
        return reports
