from agent.access import OperatingSystem, Target, commands
from agent.ecosystems import distro_ecosystem
from agent.packages.inventory import Inventory
from agent.packages.package import Package
from agent.packages.package_collector import PackageCollector
from agent.results import Unknown, UnknownError, UnknownReason

RUNNING_KERNEL = "the running kernel"
NO_RUNNING_KERNEL = "no installed package provides the running kernel"


class DpkgCollector(PackageCollector):
    name = "dpkg"
    label = "Debian packages"
    distro_ids = frozenset({"debian", "ubuntu"})

    async def collect(self, target: Target, system: OperatingSystem) -> Inventory:
        """Of the kernel packages, include only the running one (VUL-02).

        Packages are named and versioned by their source package, as OSV lists them.
        """
        ecosystem = distro_ecosystem(system)
        release = ecosystem.osv_names(system)[0]
        result = await target.session.run(commands.list_dpkg_packages())
        if result.exit_code != 0:
            raise UnknownError(
                self.label,
                UnknownReason.COLLECTION_FAILED,
                f"dpkg-query exited with {result.exit_code}",
            )
        installed = []
        for line in result.stdout.splitlines():
            fields = line.split("\t")
            if len(fields) != 5 or fields[0].split()[-1:] != ["installed"]:
                continue
            _, binary, version, source, source_version = fields
            name = ecosystem.normalize(source)
            # A signed kernel's source has versions of its own, such as 6.1.76+1. Its binary has
            # the version of the kernel it was built from, which OSV lists.
            installed.append((binary, name, version if name != source else source_version))
        kept, unknowns = _running_kernel_only(installed, system.running_kernel)
        packages = {Package(release, source, version) for _, source, version in kept}
        return Inventory(tuple(sorted(packages, key=_order)), unknowns)


def _running_kernel_only(
    installed: list[tuple[str, str, str]], running: str
) -> tuple[list[tuple[str, str, str]], tuple[Unknown, ...]]:
    """Leave out packages built from the kernel's sources at another version than the running one.

    That drops kernels that are installed but not running, their modules and headers, and the
    metapackages that follow the newest kernel. Which sources are kernels is read from the
    installed kernel images, linux-image-*.
    """
    images = [row for row in installed if row[0].startswith("linux-image-")]
    kernel_sources = {source for _, source, _ in images}
    running_names = {f"linux-image-{running}", f"linux-image-unsigned-{running}"}
    running_names.add(f"linux-image-{running}-unsigned")
    running_image = next((row for row in images if row[0] in running_names), None)
    kept = [
        row
        for row in installed
        if row[1] not in kernel_sources
        or (running_image is not None and row[2] == running_image[2])
    ]
    if images and running_image is None:
        return kept, (Unknown(RUNNING_KERNEL, UnknownReason.INCOMPLETE, NO_RUNNING_KERNEL),)
    return kept, ()


def _order(package: Package) -> tuple[str, str]:
    return package.name, package.version
