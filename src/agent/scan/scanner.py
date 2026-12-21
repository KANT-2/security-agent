import asyncio
import logging
from collections.abc import Iterable
from dataclasses import replace

from agent.access import RootRequest
from agent.advisories import AdvisoryError, AdvisoryUpdater
from agent.checks import Check, CheckLanguage
from agent.results import CheckResult, ServerReport, Status, Unknown, UnknownReason
from agent.scan.evaluator import Evaluator
from agent.servers import Server, ServerStore
from agent.snapshots import Collector, Snapshot, SnapshotStore

logger = logging.getLogger(__name__)


class Scanner:
    """Takes snapshots of registered servers and reaches verdicts from them.

    Every name is looked up before any connection, so an unknown one is rejected first (SEC-02).
    """

    def __init__(
        self,
        servers: ServerStore,
        collector: Collector,
        snapshots: SnapshotStore,
        updater: AdvisoryUpdater,
        evaluator: Evaluator,
    ) -> None:
        self.servers = servers
        self.collector = collector
        self.snapshots = snapshots
        self.updater = updater
        self.evaluator = evaluator

    @property
    def language(self) -> CheckLanguage:
        return self.evaluator.language

    async def scan(self, names: Iterable[str], *, scheduled: bool = False) -> list[ServerReport]:
        """Collect a new snapshot of each server, keep it, and report on it."""
        servers = [self.servers.get(name) for name in dict.fromkeys(names)]
        collected = await asyncio.gather(
            *(self.collector.collect(server, scheduled=scheduled) for server in servers)
        )
        for snapshot in collected:
            self.snapshots.save(snapshot)
        return await self._evaluate(collected)

    async def refresh(self, names: Iterable[str]) -> list[ServerReport]:
        """Report on each server, collecting again only where the snapshot is no longer trusted.

        A server never collected is collected. Each other one is first asked whether it may have
        changed since its latest snapshot (Collector.changed_since): with no sign of it, the
        server is judged on that snapshot without collecting (OPS-01, CHK-06). Collections are
        scheduled ones, which use permanent root grants only (SRV-05).
        """
        servers = [self.servers.get(name) for name in dict.fromkeys(names)]
        snapshots = await asyncio.gather(*(self._trusted_or_new(server) for server in servers))
        return await self._evaluate(list(snapshots))

    async def reevaluate(self, names: Iterable[str]) -> list[ServerReport]:
        """Report on the latest snapshot of each server without connecting (VUL-06, CHK-06).

        A server that was never collected is reported as NOT_COLLECTED.
        """
        servers = [self.servers.get(name) for name in names]
        latest = {server.name: self.snapshots.latest(server.name) for server in servers}
        found = [snapshot for snapshot in latest.values() if snapshot is not None]
        reports = {report.server: report for report in await self._evaluate(found)}
        never = Unknown("snapshot", UnknownReason.NOT_COLLECTED)
        return [reports.get(name) or ServerReport(name, unknowns=(never,)) for name in latest]

    def root_requests(self, server_name: str) -> list[RootRequest]:
        """The files the latest snapshot of a server could read only with the user's leave.

        See Collector.root_requests (SRV-05).
        """
        snapshot = self.snapshots.latest(self.servers.get(server_name).name)
        return self.collector.root_requests(snapshot) if snapshot else []

    def run_check(self, check: Check, server_name: str) -> CheckResult:
        """Run one version of a check, active or not, on the latest snapshot of a server.

        It never connects, so an administrator can try a draft before activating it (SRV-04). The
        model may run active versions only (AGT-04).
        """
        server = self.servers.get(server_name)
        snapshot = self.snapshots.latest(server.name)
        if snapshot is None:
            unknown = Unknown("snapshot", UnknownReason.NOT_COLLECTED)
            return CheckResult(
                server.name, check.name, Status.UNKNOWN, unknown=unknown, version=check.version
            )
        return self.evaluator.run(check, snapshot)

    async def _trusted_or_new(self, server: Server) -> Snapshot:
        latest = self.snapshots.latest(server.name)
        if latest is not None:
            change = await self.collector.changed_since(server, latest)
            if change is None:
                return latest
            # The name and the sign only: never an address or a line of the server's logs.
            logger.info("Collecting %s again: %s", server.name, change)
        snapshot = await self.collector.collect(server, scheduled=True)
        self.snapshots.save(snapshot)
        return snapshot

    async def _evaluate(self, snapshots: list[Snapshot]) -> list[ServerReport]:
        outdated: tuple[Unknown, ...] = ()
        try:
            await self.updater.update(
                {p.ecosystem for s in snapshots for p in s.inventory.packages}
            )
        except AdvisoryError as error:
            outdated = (Unknown("advisories", UnknownReason.ADVISORIES_OUTDATED, str(error)),)
        # Every check runs a program (CHK-03). In a thread, the web page answers meanwhile.
        reports = [await asyncio.to_thread(self.evaluator.evaluate, each) for each in snapshots]
        return [replace(report, unknowns=report.unknowns + outdated) for report in reports]
