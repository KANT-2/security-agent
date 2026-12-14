from agent.access import OperatingSystem, Target
from agent.packages.inventory import Inventory
from agent.packages.package_collector import PackageCollector


class NpmCollector(PackageCollector):
    name = "npm"
    label = "npm packages"

    async def collect(self, target: Target, system: OperatingSystem) -> Inventory:
        """Search the server's library roots, including nested node_modules (VUL-03).

        Leave out packages installed by the distribution (VUL-04). Report each place that could not
        be searched as an INCOMPLETE unknown.
        """
        raise NotImplementedError
