from agent.access import OperatingSystem, Target
from agent.packages.inventory import Inventory
from agent.packages.package_collector import PackageCollector


class DpkgCollector(PackageCollector):
    name = "dpkg"
    label = "Debian packages"
    distro_ids = frozenset({"debian", "ubuntu"})

    async def collect(self, target: Target, system: OperatingSystem) -> Inventory:
        """Of the kernel packages, include only the running one (VUL-02)."""
        raise NotImplementedError
