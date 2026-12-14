from collections import defaultdict
from collections.abc import Iterable
from dataclasses import replace

from agent.checks import Check, CheckStore
from agent.notify import Notification, send_all
from agent.results import CheckResult, ServerReport, Status, Unknown, UnknownReason
from agent.scan.alert import build_alert
from agent.scan.approval_required_error import ApprovalRequiredError
from agent.scan.report_store import ReportStore
from agent.scan.scanner import Scanner
from agent.servers import ServerStore


class ScheduledScan:
    """One unattended scan of all servers. A timer outside the agent starts it (OPS-01)."""

    def __init__(
        self, servers: ServerStore, checks: CheckStore, scanner: Scanner, reports: ReportStore
    ) -> None:
        self.servers = servers
        self.checks = checks
        self.scanner = scanner
        self.reports = reports

    async def run(self, channels: Iterable[str]) -> list[ServerReport]:
        channels = list(channels)
        try:
            reports = await self._scan()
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

    async def _scan(self) -> list[ServerReport]:
        names = [server.name for server in self.servers.all()]
        reports = await self.scanner.scan(names, scheduled=True)
        results: defaultdict[str, list[CheckResult]] = defaultdict(list)
        for check, server in self.checks.scheduled():
            if server in names:
                results[server].append(await self._run_check(check, server))
        return [replace(r, check_results=tuple(results[r.server])) for r in reports]

    async def _run_check(self, check: Check, server: str) -> CheckResult:
        try:
            return await self.scanner.run_check(check, server, scheduled=True)
        except ApprovalRequiredError:
            unknown = Unknown(check.name, UnknownReason.NOT_APPROVED)
            return CheckResult(server, check.name, Status.UNKNOWN, unknown=unknown)
