import asyncio
import logging
from collections.abc import Coroutine, Iterable
from dataclasses import replace
from datetime import UTC, datetime
from typing import Any, TypeVar

from agent.access import RootRequest
from agent.advisories import NVD, AdvisoryError, AdvisoryUpdater, nvd_product
from agent.checks import Check, CheckLanguage, CheckTrial
from agent.packages import Inventory
from agent.results import CheckResult, ServerReport, Status, Unknown, UnknownReason
from agent.scan.evaluator import Evaluator
from agent.scan.look_action import LookAction
from agent.scan.server_look_log import ServerLookLog
from agent.scan.suppression_store import SuppressionStore
from agent.servers import Server, ServerStore
from agent.snapshots import (
    Collector,
    ServerChange,
    ServerChangeKind,
    Snapshot,
    SnapshotStore,
)
from agent.storage import DatabaseError

logger = logging.getLogger(__name__)

# How many servers one scan is connected to at a time: with hundreds registered, all at once would
# be too much for this computer and its network.
MOST_AT_ONCE = 20

_T = TypeVar("_T")


class Scanner:
    """Takes snapshots of registered servers and reaches verdicts from them.

    Every name is looked up before any connection, so an unknown one is rejected first (SEC-02).

    Each server stands alone: whatever its data does to the code that reads, keeps or judges it, the
    others still get their reports, and it is unknown with the type of the error (SEC-06, OPS-01).
    Only a database that cannot be reached ends the scan, as then nothing can be kept.

    With suppressions, the reports people ask for (`scan`, `judge`, `check_report`) tell what administrators
    suppressed on the server (AGT-04). Those of `refresh` and `reevaluate` do not: scheduled scans
    save every result, and leave the suppressed ones out of the alert themselves.

    The database is read and written in threads: the web server runs scans on the event loop that
    also carries the shells and every open page, and one slow answer would hold them all up.

    With a log of looks, `refresh` records what it did with each server and why (#209).
    """

    def __init__(
        self,
        servers: ServerStore,
        collector: Collector,
        snapshots: SnapshotStore,
        updater: AdvisoryUpdater,
        evaluator: Evaluator,
        suppressions: SuppressionStore | None = None,
        looks: ServerLookLog | None = None,
    ) -> None:
        self.servers = servers
        self.collector = collector
        self.snapshots = snapshots
        self.updater = updater
        self.evaluator = evaluator
        self.suppressions = suppressions
        self.looks = looks

    @property
    def language(self) -> CheckLanguage:
        return self.evaluator.language

    def not_named(self, advisories: Iterable[str]) -> tuple[str, ...]:
        """Those of the ids no vulnerability data names. See AdvisoryMatcher.not_named (CHK-03)."""
        return self.evaluator.matcher.not_named(advisories)

    async def scan(self, names: Iterable[str], *, scheduled: bool = False) -> list[ServerReport]:
        """Collect a new snapshot of each server, keep it, and report on it."""
        servers = await asyncio.to_thread(self._registered, names)
        collected = await self._few_at_once(
            self._collected(server, scheduled=scheduled) for server in servers
        )
        kept = [await asyncio.to_thread(self._kept, snapshot) for snapshot in collected]
        reports = await self._evaluate(kept)
        return [await asyncio.to_thread(self.with_suppressed, report) for report in reports]

    async def collect_now(self, name: str) -> Snapshot:
        """Collect a new snapshot of a server, whatever its latest is worth, and keep it (#209).

        For an administrator who asked: a file allowed for once is read as root (SRV-05).
        """
        server = await asyncio.to_thread(self.servers.get, name)
        collected = await self._collected(server, scheduled=False)
        return await asyncio.to_thread(self._kept, collected)

    async def judge(self, snapshot: Snapshot) -> ServerReport:
        """Report on one snapshot, as `scan` does on those it collected."""
        [report] = await self._evaluate([snapshot])
        return await asyncio.to_thread(self.with_suppressed, report)

    async def refresh(self, names: Iterable[str]) -> list[ServerReport]:
        """Report on each server, collecting again only where the snapshot is no longer trusted.

        A server never collected is collected. Each other one is first asked whether it may have
        changed since its latest snapshot (Collector.changed_since): with no sign of it, the
        server is judged on that snapshot without collecting (OPS-01, CHK-06). Collections are
        scheduled ones, which use permanent root grants only (SRV-05).
        """
        servers = await asyncio.to_thread(self._registered, names)
        snapshots = await self._few_at_once(self._trusted_or_new(server) for server in servers)
        return await self._evaluate(snapshots)

    async def reevaluate(self, names: Iterable[str]) -> list[ServerReport]:
        """Report on the latest snapshot of each server without connecting (VUL-06, CHK-06).

        A server that was never collected is reported as NOT_COLLECTED.
        """
        servers = await asyncio.to_thread(self._registered, names)
        latest = {
            server.name: await asyncio.to_thread(self.snapshots.latest, server.name)
            for server in servers
        }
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
        return self.try_check(check, server_name).result

    def try_check(self, check: Check, server_name: str) -> CheckTrial:
        """What run_check finds, for an administrator who decides on the check (SRV-04).

        It runs whatever matching finds, and tells whether it would run there once active.
        """
        server = self.servers.get(server_name)
        snapshot = self.snapshots.latest(server.name)
        if snapshot is None:
            return CheckTrial(_never_collected(check, server.name))
        applies, _ = self.evaluator.applies(check, snapshot)
        return CheckTrial(self.evaluator.run(check, snapshot), applies, snapshot.collected_at)

    def check_report(self, check: Check, server_name: str) -> ServerReport:
        """The verdict of a check on the latest snapshot of a server, for the model, which may run
        active versions only (AGT-04).

        The report says it is of this check alone, with the time of the snapshot (CHK-04). It
        never connects. Raises CheckError if the check is about vulnerabilities and matching finds
        none of them there, as a scan would not run it either (CHK-03).
        """
        server = self.servers.get(server_name)
        snapshot = self.snapshots.latest(server.name)
        if snapshot is None:
            result = _never_collected(check, server.name)
            return ServerReport(server.name, check_results=(result,), only_checks=True)
        report = ServerReport(
            server.name,
            check_results=(self.evaluator.run_if_found(check, snapshot),),
            collected_at=snapshot.collected_at,
            only_checks=True,
        )
        return self.with_suppressed(report)

    def with_suppressed(self, report: ServerReport) -> ServerReport:
        """Add which of the report's results are suppressed, and lower the severities that
        administrators lowered. No verdict changes (AGT-04)."""
        if self.suppressions is None or report.status is not Status.VULNERABLE:
            return report
        results = (*report.findings, *report.check_results)
        notes = self.suppressions.notes_for(report.server)
        report = replace(report, suppressed=tuple(n for n in notes if any(map(n.covers, results))))
        return self.suppressions.with_lowered(report)

    async def _few_at_once(self, work: Iterable[Coroutine[Any, Any, _T]]) -> list[_T]:
        """The results in order, of at most MOST_AT_ONCE servers at a time."""
        places = asyncio.Semaphore(MOST_AT_ONCE)

        async def one(each: Coroutine[Any, Any, _T]) -> _T:
            async with places:
                return await each

        return await asyncio.gather(*(one(each) for each in work))

    def _registered(self, names: Iterable[str]) -> list[Server]:
        return [self.servers.get(name) for name in dict.fromkeys(names)]

    async def _trusted_or_new(self, server: Server) -> Snapshot:
        latest = await asyncio.to_thread(self.snapshots.latest, server.name)
        change = None
        if latest is not None:
            change = await self._change(server, latest)
            if change is None:
                await asyncio.to_thread(self._looked, server, LookAction.KEPT)
                return latest
            # The name and the sign only: never an address or a line of the server's logs.
            logger.info("Collecting %s again: %s", server.name, change)
        await asyncio.to_thread(self._looked, server, LookAction.COLLECTED, change)
        collected = await self._collected(server, scheduled=True)
        return await asyncio.to_thread(self._kept, collected)

    def _looked(
        self, server: Server, action: LookAction, change: ServerChange | None = None
    ) -> None:
        if self.looks is not None:
            self.looks.add(server.name, action, change.kind if change else None)

    async def _change(self, server: Server, latest: Snapshot) -> ServerChange | None:
        try:
            return await self.collector.changed_since(server, latest)
        except DatabaseError:
            raise
        except Exception as error:  # noqa: BLE001 - one server must not end the scan of the others.
            return ServerChange(ServerChangeKind.NOT_CONFIRMED, type(error).__name__)

    async def _collected(self, server: Server, *, scheduled: bool) -> Snapshot:
        try:
            return await self.collector.collect(server, scheduled=scheduled)
        except DatabaseError:
            raise
        except Exception as error:  # noqa: BLE001 - one server must not end the scan of the others.
            return _failed(server.name, datetime.now(UTC), error)

    def _kept(self, snapshot: Snapshot) -> Snapshot:
        """Save a snapshot. One the database refuses is replaced by one that says so."""
        try:
            self.snapshots.save(snapshot)
        except DatabaseError:
            raise
        except Exception as error:  # noqa: BLE001 - one server must not end the scan of the others.
            snapshot = _failed(snapshot.server, snapshot.collected_at, error)
            self.snapshots.save(snapshot)
        return snapshot

    async def _evaluate(self, snapshots: list[Snapshot]) -> list[ServerReport]:
        outdated: tuple[Unknown, ...] = ()
        try:
            await self.updater.update(_ecosystems(snapshots))
        except AdvisoryError as error:
            outdated = (Unknown("advisories", UnknownReason.ADVISORIES_OUTDATED, str(error)),)
        # Every check runs a program (CHK-03). In a thread, the web page answers meanwhile.
        reports = [await asyncio.to_thread(self._report, each) for each in snapshots]
        return [replace(report, unknowns=report.unknowns + outdated) for report in reports]

    def _report(self, snapshot: Snapshot) -> ServerReport:
        try:
            return self.evaluator.evaluate(snapshot)
        except DatabaseError:
            raise
        except Exception as error:  # noqa: BLE001 - one server must not end the scan of the others.
            logger.warning("Could not judge %s (%s)", snapshot.server, type(error).__name__)
            unknown = Unknown("verdicts", UnknownReason.CHECK_FAILED, type(error).__name__)
            return ServerReport(
                snapshot.server, unknowns=(unknown,), collected_at=snapshot.collected_at
            )


def _never_collected(check: Check, server: str) -> CheckResult:
    unknown = Unknown("snapshot", UnknownReason.NOT_COLLECTED)
    return CheckResult(server, check.name, Status.UNKNOWN, unknown=unknown, version=check.version)


def _failed(server: str, at: datetime, error: Exception) -> Snapshot:
    """A snapshot that says it could not be taken. Only the type of the error is kept: its message
    may hold text from the server or a secret."""
    logger.warning("Could not take a snapshot of %s (%s)", server, type(error).__name__)
    unknown = Unknown("snapshot", UnknownReason.COLLECTION_FAILED, type(error).__name__)
    return Snapshot(server, at, inventory=Inventory(unknowns=(unknown,)))


def _ecosystems(snapshots: list[Snapshot]) -> set[str]:
    """The data the snapshots need: their packages' ecosystems, and NVD for a package of another
    repository that the reviewed table maps (#108)."""
    needed = {p.ecosystem for s in snapshots for p in s.inventory.packages}
    if any(nvd_product(p) for s in snapshots for p in s.inventory.outside):
        needed.add(NVD)
    return needed
