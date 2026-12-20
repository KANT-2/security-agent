import asyncio
import logging
from collections.abc import Sequence
from datetime import timedelta

from agent.scan.scan_run_log import ScanRunLog
from agent.scan.scheduled_scan import ScheduledScan
from agent.storage import Database

# The advisory lock every process of the agent takes to run the scheduled scan. Any number works,
# as long as all of them use the same one and nothing else does.
SCAN_LOCK = 0x76756C6E5F736361

# How long a process waits to look again after another process held the lock, or after the
# timer itself failed, such as when the database was down.
RETRY_SECONDS = 60.0

logger = logging.getLogger(__name__)


class ScanTimer:
    """Starts the scheduled scan every `interval`, in the web process (OPS-01).

    Every web process may run one. A database lock lets one scan run at a time, and the latest
    start, kept in the database, tells all of them when the next is due: a restart does not scan
    again early, and a scan still running makes the next wait. A scan longer than the interval is
    followed by the next at once. A failed scan tells the channels itself (ScheduledScan) and is
    recorded here; the timer goes on. It needs no model and no open browser.

    While nobody would hear of the results, such as when the only user stopped receiving them in
    the chat and there is no channel, a due scan waits without being recorded, and starts once
    someone would (OPS-01, WEB-02).
    """

    def __init__(
        self,
        database: Database,
        scan: ScheduledScan,
        runs: ScanRunLog,
        channels: Sequence[str],
        interval: timedelta,
    ) -> None:
        if interval <= timedelta(0):
            raise ValueError("The scan interval must be more than 0")
        self.database = database
        self.scan = scan
        self.runs = runs
        self.channels = list(channels)
        self.interval = interval

    async def run_forever(self) -> None:
        """Scan whenever it is due, until cancelled. No failure ends it."""
        while True:
            try:
                wait = await self.run_if_due()
            except Exception as error:  # noqa: BLE001 - the web server must keep running.
                # Only the type: a message may hold a secret.
                logger.warning("The scheduled scan timer failed (%s)", type(error).__name__)
                wait = RETRY_SECONDS
            await asyncio.sleep(wait)

    async def run_if_due(self) -> float:
        """Scan if it is due and no other process is scanning.

        Returns the seconds until it is worth looking again.
        """
        with self.database.try_lock(SCAN_LOCK) as taken:
            if not taken:
                return RETRY_SECONDS
            elapsed = self.runs.since_last_start()
            if elapsed is not None and elapsed < self.interval:
                return (self.interval - elapsed).total_seconds()
            if not self.scan.can_tell(self.channels):
                return RETRY_SECONDS
            # Results and notifications are kept in monthly partitions, which must exist.
            self.database.ensure_partitions()
            self.runs.started()
            try:
                await self.scan.run(self.channels)
            except Exception as error:  # noqa: BLE001 - told by the scan, recorded here.
                self.runs.failed(type(error).__name__)
                logger.warning("The scheduled scan failed (%s)", type(error).__name__)
            else:
                self.runs.finished()
        return self.interval.total_seconds()
