from collections import defaultdict
from collections.abc import AsyncIterator, Iterable
from datetime import UTC, datetime, timedelta

from agent.advisories.advisory import Advisory
from agent.advisories.advisory_error import AdvisoryError
from agent.advisories.advisory_store import AdvisoryStore
from agent.advisories.nvd_matcher import NVD
from agent.advisories.nvd_updater import NvdUpdater
from agent.advisories.osv_client import OsvClient

# Download everything again when at least this share of an ecosystem's records changed. Past it,
# fetching the records one by one downloads about as much as the archive (VUL-01, 2026-12-16).
FULL_DOWNLOAD_SHARE = 0.1
# Changes are asked for from this long before the last update, in case this computer's clock is
# ahead of OSV's. Applying a change twice gives the same data.
CLOCK_MARGIN = timedelta(hours=1)
_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)


class AdvisoryUpdater:
    def __init__(
        self, client: OsvClient, store: AdvisoryStore, nvd: NvdUpdater | None = None
    ) -> None:
        """`nvd` downloads NVD's records when NVD is among the ecosystems asked for (#108)."""
        self.client = client
        self.store = store
        self.nvd = nvd

    async def update(self, ecosystems: Iterable[str]) -> None:
        """Bring the given ecosystems up to date. Raises AdvisoryError if any of them fails.

        Download everything the first time and only the changes after that. When too many records
        have changed at once, or the data was kept in an earlier format (as before records had
        their publication date), download everything again (VUL-01).

        `ecosystems` are releases as packages name them, such as Debian:12. Releases of one
        ecosystem share one download. One that fails leaves its earlier data, and the others are
        still updated. NVD among them brings NVD's records up to date as well (#108).
        """
        releases: dict[str, set[str]] = defaultdict(set)
        names = set(ecosystems)
        for name in names - {NVD}:
            releases[name.partition(":")[0]].add(name)
        failures = []
        if NVD in names and self.nvd is not None:
            try:
                await self.nvd.update()
            except AdvisoryError as error:
                failures.append(str(error))
        for ecosystem in sorted(releases):
            try:
                await self._update(ecosystem, sorted(releases[ecosystem]))
            except AdvisoryError as error:
                failures.append(str(error))
        if failures:
            raise AdvisoryError("; ".join(failures))

    async def _update(self, ecosystem: str, releases: list[str]) -> None:
        started = datetime.now(UTC)
        updated = [self.store.changes_since(release) for release in releases]
        if None not in updated:
            since = min(date for date in updated if date is not None) - CLOCK_MARGIN
            changed = await self.client.changed_ids(ecosystem, since)
            if not changed:
                await self.store.merge_releases(releases, _nothing(), started)
                return
            total = len(await self.client.changed_ids(ecosystem, _EPOCH))
            if len(changed) < FULL_DOWNLOAD_SHARE * total:
                await self.store.merge_releases(
                    releases, self.client.fetch(ecosystem, changed), started
                )
                return
        await self.store.replace_releases(releases, self.client.fetch_all(ecosystem), started)


async def _nothing() -> AsyncIterator[Advisory]:
    return
    yield
