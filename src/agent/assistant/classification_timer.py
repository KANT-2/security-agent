from collections.abc import Callable, Sequence
from datetime import date, timedelta

from agent.assistant.classification_job import ClassificationJob
from agent.assistant.classification_run_log import ClassificationRunLog
from agent.notify import NotificationError
from agent.scan import JobTimer
from agent.storage import Database

# The advisory lock every process takes to classify, `vuln-agent classify` too.
CLASSIFY_LOCK = 0x76756C6E5F636C73


class ClassificationTimer(JobTimer):
    """Classifies new vulnerabilities and has checks written every `interval`, in the web process
    (AGT-05, 2026-12-21).

    It runs apart from the scheduled scan, with a timer and a lock of its own, so neither a model
    that fails nor one that is slow keeps a scan from running (OPS-01). `make_job` makes a new job
    for each run, as each has its own token budget. A run tells only what it did, and one that
    failed is told too.
    """

    job = "classification of new vulnerabilities"
    lock = CLASSIFY_LOCK

    def __init__(
        self,
        database: Database,
        make_job: Callable[[], ClassificationJob],
        runs: ClassificationRunLog,
        since: date,
        channels: Sequence[str],
        interval: timedelta,
    ) -> None:
        super().__init__(database, runs, interval)
        self.make_job = make_job
        self.since = since
        self.channels = list(channels)

    def can_tell(self) -> bool:
        return self.make_job().can_tell(self.channels)

    async def run_job(self) -> None:
        job = self.make_job()
        try:
            await job.run(self.since, self.channels, only_new=True)
        except NotificationError:
            # A channel failed after the result was posted: the result is told, not a failure.
            raise
        except Exception as error:
            await job.tell_failure(type(error).__name__, self.channels)
            raise
