import asyncio
import hashlib
import logging
from collections.abc import Sequence
from uuid import UUID, uuid4

from agent.results import ServerReport
from agent.scan.scan_stage import ScanStage
from agent.scan.scan_timer import ScanTimer
from agent.scan.scheduled_scan import ScheduledScan
from agent.scan.server_scan import ServerScan
from agent.scan.server_scan_log import ServerScanLog
from agent.servers import ServerError
from agent.storage import Database

logger = logging.getLogger(__name__)

# How many of these scans one web process runs at a time. Each holds a database connection for
# its lock while it runs, and the page needs the others (Database has 10).
MOST_SCANS = 3


class ServerScans:
    """Scans of one server that an administrator starts from the page (#209).

    The same code as the scheduled scan collects, judges, tells and saves, so no model decides
    anything (AGT-03). The server is always collected again: the administrator wants to see it as
    it is now. What is new goes where the scheduled scan's results go, the chat and the channels,
    as saved results are never told again (VUL-06).

    A scan runs in the background of the web process, as finding libraries alone can take many
    minutes. Database locks keep it apart from another scan of the same server and from a
    scheduled scan, whichever process runs them. The scheduled scan waits for it and then runs.

    The report of each server's latest scan is kept in memory for the page, until the web server
    stops. What it found stays in the database.
    """

    def __init__(self, database: Database, scan: ScheduledScan, log: ServerScanLog) -> None:
        self.database = database
        self.scan = scan
        self.log = log
        self._tasks: dict[UUID, asyncio.Task[None]] = {}
        self._stages: dict[UUID, ScanStage] = {}
        # By server: the latest scan that ended here and its report.
        self._reports: dict[str, tuple[UUID, ServerReport]] = {}

    async def start(self, server: str, channels: Sequence[str], *, actor: int | None) -> None:
        """Start a scan, and return once it runs. Raises ServerError if it cannot start now."""
        name = (await asyncio.to_thread(self.scan.servers.get, server)).name
        if len(self._tasks) >= MOST_SCANS:
            raise ServerError(
                f"{MOST_SCANS} servers are being scanned now: try again when one ends",
                code="too_many_scans",
            )
        scan = uuid4()
        began: asyncio.Future[None] = asyncio.get_running_loop().create_future()
        task = asyncio.create_task(self._run(scan, name, list(channels), actor, began))
        self._tasks[scan] = task
        task.add_done_callback(lambda _: self._ended(scan))
        await began

    def latest(self, server: str) -> ServerScan | None:
        return self.log.latest(server)

    def stage(self, scan: UUID) -> ScanStage | None:
        """What a scan is doing now, or None if it does not run in this process."""
        return self._stages.get(scan)

    def report(self, scan: ServerScan) -> ServerReport | None:
        """What a scan found, if it ended in this process and is the server's latest."""
        kept = self._reports.get(scan.server)
        return kept[1] if kept is not None and kept[0] == scan.scan else None

    def _ended(self, scan: UUID) -> None:
        self._tasks.pop(scan, None)
        self._stages.pop(scan, None)

    async def _run(
        self,
        scan: UUID,
        server: str,
        channels: list[str],
        actor: int | None,
        began: asyncio.Future[None],
    ) -> None:
        try:
            with self.database.try_lock(_lock(server), beside=ScanTimer.lock) as taken:
                if not taken:
                    raise ServerError(
                        f"{server} is being scanned now, by the schedule or an administrator:"
                        " try again when it ends",
                        code="scan_running",
                    )
                # Results and notifications are kept in monthly partitions, which must exist.
                await asyncio.to_thread(self.database.ensure_partitions)
                self._stages[scan] = ScanStage.COLLECTING
                await asyncio.to_thread(self.log.started, scan, server, actor=actor)
                began.set_result(None)
                await self._scan(scan, server, channels, actor)
        except Exception as error:  # noqa: BLE001 - told to the caller, or logged below.
            if not began.done():
                began.set_exception(error)
                return
            # Only the type: the message may hold an address or a secret.
            logger.warning("The scan of %s failed (%s)", server, type(error).__name__)
        finally:
            if not began.done():
                began.cancel()

    async def _scan(self, scan: UUID, server: str, channels: list[str], actor: int | None) -> None:
        try:
            snapshot = await self.scan.scanner.collect_now(server)
            self._stages[scan] = ScanStage.JUDGING
            report = await self.scan.scanner.judge(snapshot)
            # Kept before it is told: a channel that cannot be reached must not hide it here.
            self._reports[server] = (scan, report)
            self._stages[scan] = ScanStage.TELLING
            await self.scan.tell([report], channels)
        except BaseException as error:
            # Stopping the web server cancels it: that is an end too.
            self.log.failed(scan, server, type(error).__name__, actor=actor)
            raise
        await asyncio.to_thread(self.log.finished, scan, server, report.status, actor=actor)


def _lock(server: str) -> int:
    """The advisory lock of one server's scan: 64 bits of a hash, the same in every process."""
    digest = hashlib.sha256(f"scan of {server}".encode()).digest()
    return int.from_bytes(digest[:8], signed=True)
