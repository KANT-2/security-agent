from collections.abc import Iterable

from agent.advisories.advisory_store import AdvisoryStore
from agent.advisories.osv_client import OsvClient


class AdvisoryUpdater:
    def __init__(self, client: OsvClient, store: AdvisoryStore) -> None:
        self.client = client
        self.store = store

    async def update(self, ecosystems: Iterable[str]) -> None:
        """Bring the given ecosystems up to date. Raises AdvisoryError if any of them fails.

        Download everything the first time and only the changes after that. When too many records
        have changed at once, download everything again (VUL-01).
        """
        raise NotImplementedError
