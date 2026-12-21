import asyncio
import tempfile
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path

from agent.advisories.advisory_error import AdvisoryError
from agent.advisories.nvd_client import NvdClient
from agent.advisories.nvd_feed_file import NvdFeedFile
from agent.advisories.nvd_feed_meta import NvdFeedMeta
from agent.advisories.nvd_store import FORMAT, NvdStore

# NVD's year files start with 2002, which also holds the CVEs of 1999 to 2001.
FIRST_YEAR = 2002
MODIFIED = "modified"
# The modified file holds the records NVD changed in the last eight days. Data older than this
# is brought up to date from the year files again, with a day to spare.
CHANGES_COVER = timedelta(days=7)


class NvdUpdater:
    """Keeps the NVD data up to date from NVD's feed files (#108).

    The first time, it downloads every year file and the modified file. After that, only the
    modified file, unless the data is older than the modified file covers or was kept in an
    earlier format: then the year files again. A file whose .meta SHA-256 is the one written
    before is not downloaded. Raises AdvisoryError if anything fails; the earlier data is kept.
    Updates run one at a time: a scan that starts during the first download waits for it, and
    then finds nothing to download.
    """

    def __init__(
        self,
        client: NvdClient,
        store: NvdStore,
        now: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        self.client = client
        self.store = store
        self.now = now
        self._running = asyncio.Lock()

    async def update(self) -> list[str]:
        """Bring the data up to date. Returns the names of the feeds that were downloaded."""
        async with self._running:
            return await self._update()

    async def _update(self) -> list[str]:
        started = self.now()
        state = self.store.state()
        wipe = state is not None and state[1] != FORMAT
        full = state is None or wipe or started - state[0] > CHANGES_COVER
        feeds = [*map(str, range(FIRST_YEAR, started.year + 1)), MODIFIED] if full else [MODIFIED]
        known = {} if wipe else self.store.feed_hashes()
        metas = {feed: await self._meta(feed, started) for feed in feeds}
        changed = {
            feed: meta
            for feed, meta in metas.items()
            if meta is not None and meta.sha256 != known.get(feed)
        }
        with tempfile.TemporaryDirectory(prefix="vuln-agent-nvd-") as folder:
            files = []
            for feed, meta in changed.items():
                path = Path(folder) / f"{feed}.json.gz"
                await self.client.download(feed, meta, path)
                files.append(NvdFeedFile(feed, meta.sha256, path))
            await asyncio.to_thread(self.store.write, files, started, wipe=wipe)
        return list(changed)

    async def _meta(self, feed: str, now: datetime) -> NvdFeedMeta | None:
        meta = await self.client.meta(feed)
        # Early in January, NVD may not have a file for the new year yet.
        if meta is None and feed != str(now.year):
            raise AdvisoryError(f"Could not download the NVD {feed} data: it was not found")
        return meta
