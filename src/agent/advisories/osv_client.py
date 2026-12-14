from collections.abc import AsyncIterator
from datetime import datetime

from agent.advisories.advisory import Advisory

BASE_URL = "https://osv-vulnerabilities.storage.googleapis.com"


class OsvClient:
    """Downloads OSV data. Raises AdvisoryError if a download fails."""

    def fetch_all(self, ecosystem: str) -> AsyncIterator[Advisory]:
        """Yield every record of an ecosystem from its all.zip."""
        raise NotImplementedError

    async def changed_ids(self, ecosystem: str, since: datetime) -> list[str]:
        """Return the records changed after a time, from modified_id.csv."""
        raise NotImplementedError

    def fetch(self, ecosystem: str, ids: list[str]) -> AsyncIterator[Advisory]:
        """Yield single records, including withdrawn ones."""
        raise NotImplementedError
