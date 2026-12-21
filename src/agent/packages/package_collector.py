from abc import ABC, abstractmethod

from agent.access import OperatingSystem, Target
from agent.packages.inventory import Inventory


class PackageCollector(ABC):
    name: str
    # How reports call what it lists.
    label: str
    # Empty for collectors that work on every distribution.
    distro_ids: frozenset[str] = frozenset()

    def supports(self, system: OperatingSystem) -> bool:
        return not self.distro_ids or system.distro_id in self.distro_ids

    @abstractmethod
    async def collect(self, target: Target, system: OperatingSystem) -> Inventory:
        """List the installed packages. Raises UnknownError if none can be read at all."""
