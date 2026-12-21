from collections.abc import Sequence
from datetime import timedelta

from agent.scan.job_timer import JobTimer
from agent.scan.scan_run_log import ScanRunLog
from agent.scan.scheduled_scan import ScheduledScan
from agent.storage import Database


class ScanTimer(JobTimer):
    """Starts the scheduled scan every `interval`, in the web process (OPS-01).

    A failed scan tells the channels itself (ScheduledScan). It needs no model and no open
    browser. A due scan waits while nobody would hear of it, such as when the only user stopped
    receiving results in the chat and there is no channel (OPS-01, WEB-02).
    """

    job = "scheduled scan"
    lock = 0x76756C6E5F736361

    def __init__(
        self,
        database: Database,
        scan: ScheduledScan,
        runs: ScanRunLog,
        channels: Sequence[str],
        interval: timedelta,
    ) -> None:
        super().__init__(database, runs, interval)
        self.scan = scan
        self.channels = list(channels)

    def can_tell(self) -> bool:
        return self.scan.can_tell(self.channels)

    async def run_job(self) -> None:
        await self.scan.run(self.channels)
