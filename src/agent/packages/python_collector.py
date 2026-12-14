from agent.access import OperatingSystem, Target
from agent.packages.inventory import Inventory
from agent.packages.package_collector import PackageCollector


class PythonCollector(PackageCollector):
    name = "python"
    label = "Python packages"

    async def collect(self, target: Target, system: OperatingSystem) -> Inventory:
        """Search the server's library roots, including every virtual environment (VUL-03).

        Leave out packages installed by the distribution (VUL-04). Report each place that could not
        be searched as an INCOMPLETE unknown.
        """
        raise NotImplementedError
