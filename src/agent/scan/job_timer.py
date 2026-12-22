import asyncio
import logging
from abc import ABC, abstractmethod
from datetime import timedelta

from agent.scan.scan_run_log import ScanRunLog
from agent.storage import Database

# How long a process waits to look again after another process held the lock, or after the
# timer itself failed, such as when the database was down.
RETRY_SECONDS = 60.0

logger = logging.getLogger(__name__)


class JobTimer(ABC):
    """Starts a job every `interval`, in the web process.

    Every web process may run one. A database lock lets one run at a time, and the latest start,
    kept in the database, tells all of them when the next is due: a restart does not run it again
    early, and one still running makes the next wait. A run longer than the interval is followed
    by the next at once. A failed run is recorded and the timer goes on.

    While nobody would hear of the results, a due run waits without being recorded, and starts
    once someone would.
    """

    # What it runs, as the log calls it.
    job: str
    # The advisory lock every process takes to run it. Nothing else uses the same number.
    lock: int

    def __init__(self, database: Database, runs: ScanRunLog, interval: timedelta) -> None:
        if interval <= timedelta(0):
            raise ValueError("The interval must be more than 0")
        self.database = database
        self.runs = runs
        self.interval = interval

    @abstractmethod
    def can_tell(self) -> bool:
        """Whether anyone would hear of the results."""

    @abstractmethod
    async def run_job(self) -> None:
        """Run it once. It tells its own failures."""

    async def run_forever(self) -> None:
        """Run whenever it is due, until cancelled. No failure ends it."""
        while True:
            try:
                wait = await self.run_if_due()
            except Exception as error:  # noqa: BLE001 - the web server must keep running.
                # Only the type: a message may hold a secret.
                logger.warning("The %s timer failed (%s)", self.job, type(error).__name__)
                wait = RETRY_SECONDS
            await asyncio.sleep(wait)

    async def run_if_due(self) -> float:
        """Run if it is due and no other process is running it.

        Returns the seconds until it is worth looking again.
        """
        with self.database.try_lock(self.lock) as taken:
            if not taken:
                return RETRY_SECONDS
            elapsed = self.runs.since_last_start()
            if elapsed is not None and elapsed < self.interval:
                return (self.interval - elapsed).total_seconds()
            if not self.can_tell():
                return RETRY_SECONDS
            # Results and notifications are kept in monthly partitions, which must exist.
            await asyncio.to_thread(self.database.ensure_partitions)
            self.runs.started()
            try:
                await self.run_job()
            except Exception as error:  # noqa: BLE001 - told by the job, recorded here.
                self.runs.failed(type(error).__name__)
                logger.warning("The %s failed (%s)", self.job, type(error).__name__)
            else:
                self.runs.finished()
        return self.interval.total_seconds()
