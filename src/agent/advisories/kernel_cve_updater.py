import logging
from collections.abc import Callable
from datetime import UTC, datetime, timedelta

from agent.advisories.advisory_error import AdvisoryError
from agent.advisories.kernel_cve_client import KernelCveClient
from agent.advisories.kernel_cve_store import KernelCveStore

logger = logging.getLogger(__name__)

# The archive is tens of megabytes and has no list of changes, so it is not downloaded at every scan.
KEPT_FOR = timedelta(days=7)
# How long until a download that failed is tried again.
TRY_AGAIN_AFTER = timedelta(hours=12)


class KernelCveUpdater:
    """Keeps the source files of the kernel's CVEs up to date (#99).

    They only tell which modules a vulnerability is in, and change no verdict. So a download that
    fails is logged and leaves what was kept, and never makes a scan incomplete.
    """

    def __init__(
        self,
        client: KernelCveClient,
        store: KernelCveStore,
        now: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        self.client = client
        self.store = store
        self.now = now
        self._failed_at: datetime | None = None

    async def update(self) -> None:
        now = self.now()
        kept = self.store.updated_at()
        if kept is not None and now - kept < KEPT_FOR:
            return
        if self._failed_at is not None and now - self._failed_at < TRY_AGAIN_AFTER:
            return
        try:
            self.store.save(await self.client.fetch(), now)
            self._failed_at = None
        except AdvisoryError as error:
            self._failed_at = now
            logger.warning("%s", error)
