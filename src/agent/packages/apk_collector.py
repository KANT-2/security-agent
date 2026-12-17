import re

from agent.access import OperatingSystem, Target, commands
from agent.ecosystems import distro_ecosystem
from agent.packages.inventory import Inventory
from agent.packages.package import Package
from agent.packages.package_collector import PackageCollector
from agent.results import UnknownError, UnknownReason

# The kernels Alpine ships, as linux-<flavor>. Other linux-* packages, such as linux-pam, are not.
KERNEL_FLAVORS = frozenset({"lts", "virt", "edge", "stable", "rpi", "rpi2", "rpi4"})


class ApkCollector(PackageCollector):
    name = "apk"
    label = "Alpine packages"
    distro_ids = frozenset({"alpine"})

    async def collect(self, target: Target, system: OperatingSystem) -> Inventory:
        """Of the kernel packages, include only the running one (VUL-02).

        Packages are named by their origin, the source package OSV lists. apk keeps one version
        of a kernel: when it was upgraded and the server not restarted, the running kernel is no
        longer installed, so its version is read from the kernel release instead. The releases of
        the installed kernels go in `kernels`, to tell whether a newer one waits for a reboot.
        """
        release = distro_ecosystem(system).osv_names(system)[0]
        result = await target.session.run(commands.list_apk_packages())
        if result.exit_code != 0:
            raise UnknownError(
                self.label, UnknownReason.COLLECTION_FAILED, f"grep exited with {result.exit_code}"
            )
        installed = _parse(result.stdout)
        running = re.fullmatch(r"(.+)-(\d+)-([a-z0-9]+)", system.running_kernel)
        packages = set()
        kernels = set()
        for name, version, origin in installed:
            flavor = origin.removeprefix("linux-")
            if origin.startswith("linux-") and flavor in KERNEL_FLAVORS:
                built = re.fullmatch(r"(.+)-r(\d+)", version)
                if name == origin and built:
                    # linux-lts 6.6.32-r0 runs as 6.6.32-0-lts.
                    kernels.add(f"{built[1]}-{built[2]}-{flavor}")
                if running is None or flavor != running[3]:
                    continue
                version = f"{running[1]}-r{running[2]}"
            packages.add(Package(release, origin, version))
        ordered = tuple(sorted(packages, key=lambda p: (p.name, p.version)))
        return Inventory(ordered, kernels=tuple(sorted(kernels)))


def _parse(text: str) -> list[tuple[str, str, str]]:
    """Name, version and origin of each package. A package without an origin is its own."""
    installed = []
    name = version = origin = ""
    for line in [*text.splitlines(), "P:"]:
        key, _, value = line.partition(":")
        if key == "P":
            if name and version:
                installed.append((name, version, origin or name))
            name, version, origin = value, "", ""
        elif key == "V":
            version = value
        elif key == "o":
            origin = value
    return installed
