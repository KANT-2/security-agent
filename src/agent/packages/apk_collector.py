import re

from agent.access import OperatingSystem, Target, commands
from agent.ecosystems import distro_ecosystem
from agent.packages.installed_package import InstalledPackage
from agent.packages.inventory import Inventory
from agent.packages.listing_error import empty_listing, listing_error, unreadable_entries
from agent.packages.package import Package
from agent.packages.package_collector import PackageCollector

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

        A database without any package is unknown, and so are entries that cannot be read
        (CHK-04).
        """
        release = distro_ecosystem(system).osv_names(system)[0]
        result = await target.session.run(commands.list_apk_packages())
        if result.exit_code != 0:
            raise listing_error(self.label, "grep", result)
        installed, unreadable = parse_installed(result.stdout)
        if not installed:
            raise empty_listing(self.label, "the apk database")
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
        unknowns = unreadable_entries(self.label, "the apk database", unreadable)
        binaries = tuple(
            InstalledPackage(origin, name, version) for name, version, origin in installed
        )
        return Inventory(ordered, unknowns, tuple(sorted(kernels)), binaries=binaries)


def parse_installed(text: str) -> tuple[list[tuple[str, str, str]], int]:
    """Name, version and origin of each package, and how many entries lack a name or a version.
    A package without an origin is its own."""
    installed = []
    unreadable = 0
    name = version = origin = ""
    for line in [*text.splitlines(), "P:"]:
        key, _, value = line.partition(":")
        if key == "P":
            if name and version:
                installed.append((name, version, origin or name))
            elif name or version or origin:
                unreadable += 1
            name, version, origin = value, "", ""
        elif key == "V":
            version = value
        elif key == "o":
            origin = value
    return installed, unreadable
