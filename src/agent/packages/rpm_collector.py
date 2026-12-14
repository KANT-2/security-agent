from agent.access import OperatingSystem, Target
from agent.packages.inventory import Inventory
from agent.packages.package_collector import PackageCollector


class RpmCollector(PackageCollector):
    name = "rpm"
    label = "RPM packages"
    distro_ids = frozenset(
        {"rhel", "rocky", "almalinux", "sles", "sles_sap", "opensuse-leap", "opensuse-tumbleweed"}
    )

    async def collect(self, target: Target, system: OperatingSystem) -> Inventory:
        """Of the kernel packages, include only the running one (VUL-02)."""
        raise NotImplementedError
