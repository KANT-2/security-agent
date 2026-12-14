from agent.advisories.advisory_store import AdvisoryStore
from agent.packages import Inventory
from agent.results import ServerReport


class AdvisoryMatcher:
    """Decides which installed packages are affected. Same input, same result (AGT-03)."""

    def __init__(self, store: AdvisoryStore) -> None:
        self.store = store

    def match(self, server: str, inventory: Inventory) -> ServerReport:
        """Match an inventory against the stored advisories.

        Compare versions with the package's own Ecosystem (VUL-02, VUL-04). Keep the inventory's
        unknowns, and add one for each package whose ecosystem has no data or whose version cannot
        be compared (CHK-04).
        """
        raise NotImplementedError
