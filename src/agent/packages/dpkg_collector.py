import re
from collections import defaultdict
from collections.abc import Iterator

from agent.access import OperatingSystem, Target, commands
from agent.ecosystems import distro_ecosystem
from agent.packages.installed_package import InstalledPackage
from agent.packages.inventory import Inventory
from agent.packages.listing_error import empty_listing, listing_error, unreadable_entries
from agent.packages.outside_package import OutsidePackage
from agent.packages.package import Package
from agent.packages.package_collector import PackageCollector
from agent.results import Unknown, UnknownReason

RUNNING_KERNEL = "the running kernel"
NO_RUNNING_KERNEL = "no installed package provides the running kernel"
ORIGINS = "package repositories"

# The origins, in their Release files, of the repositories whose packages OSV lists. Ubuntu Pro's
# are among them. Debian Backports is not: the security tracker does not follow it (CHK-07).
_COVERED_ORIGINS = {
    "Debian": frozenset({"Debian"}),
    "Ubuntu": frozenset({"Ubuntu", "UbuntuESM", "UbuntuESMApps"}),
}
_NO_REPOSITORY = "no configured repository"
_UNNAMED = "an unnamed repository"
_DPKG_STATUS = "/var/lib/dpkg/status"
# The states of a package without files on the server, the last word of its dpkg status. In every
# other one, such as half-configured, triggers-pending or unpacked, its programs are there and may
# run, although the installation did not end. apt takes them for installed too.
ABSENT = frozenset({"not-installed", "config-files"})


class DpkgCollector(PackageCollector):
    name = "dpkg"
    label = "Debian packages"
    distro_ids = frozenset({"debian", "ubuntu"})

    async def collect(self, target: Target, system: OperatingSystem) -> Inventory:
        """Of the kernel packages, include only the running one (VUL-02).

        A package counts as installed while its files are there, even if its installation did not
        end. A listing without any package is unknown, and so are lines that cannot be read
        (CHK-04).

        Packages are named and versioned by their source package, as OSV lists them. Packages that
        came from another repository than the distribution's, or from no repository, are left out
        and reported as not covered, one entry for each origin (CHK-07). They are kept with their
        own names and versions in `outside` too, to be matched against NVD (#108). The releases of
        every installed kernel image go in `kernels`, to tell whether a newer one waits for a
        reboot.
        """
        ecosystem = distro_ecosystem(system)
        release = ecosystem.osv_names(system)[0]
        result = await target.session.run(commands.list_dpkg_packages())
        if result.exit_code != 0:
            raise listing_error(self.label, "dpkg-query", result)
        installed = []
        versions: dict[str, str] = {}
        unreadable = 0
        for line in filter(None, result.stdout.splitlines()):
            fields = line.split("\t")
            state = fields[0].split()[-1:]
            if state and state[0] in ABSENT:
                continue
            if len(fields) != 5 or not state or not all(fields[1:]):
                unreadable += 1
                continue
            _, binary, version, source, source_version = fields
            versions[binary] = version
            name = ecosystem.normalize(source)
            # A signed kernel's source has versions of its own, such as 6.1.76+1. Its binary has
            # the version of the kernel it was built from, which OSV lists.
            installed.append((binary, name, version if name != source else source_version))
        if not installed:
            raise empty_listing(self.label, "dpkg-query")
        kept, unknowns = _running_kernel_only(installed, system.running_kernel)
        unknowns += unreadable_entries(self.label, "dpkg-query", unreadable)
        origins = await target.session.run(commands.list_apt_origins())
        uncovered = _uncovered(origins.stdout, _COVERED_ORIGINS[ecosystem.name])
        if origins.exit_code != 0 or uncovered is None:
            detail = f"apt-cache exited with {origins.exit_code}"
            unknowns += (Unknown(ORIGINS, UnknownReason.INCOMPLETE, detail),)
            uncovered = {}
        packages = {Package(release, s, v) for b, s, v in kept if b not in uncovered}
        by_origin: dict[str, set[str]] = defaultdict(set)
        outside = set()
        for binary, _, _ in kept:
            if binary in uncovered:
                by_origin[uncovered[binary]].add(binary)
                outside.add(OutsidePackage(self.name, binary, versions[binary], uncovered[binary]))
        unknowns += tuple(
            Unknown(f"packages from {origin}", UnknownReason.NOT_COVERED, ", ".join(sorted(names)))
            for origin, names in sorted(by_origin.items())
        )
        return Inventory(
            tuple(sorted(packages, key=_order)),
            unknowns,
            _kernels(installed),
            tuple(sorted(outside, key=lambda p: (p.name, p.version))),
            tuple(InstalledPackage(source, name, versions[name]) for name, source, _ in installed),
        )


def _uncovered(policy: str, covered: frozenset[str]) -> dict[str, str] | None:
    """The installed packages that no covered repository gave, each with where it came from.

    `policy` is what list_apt_origins prints. A package is judged by the repositories that give
    its installed version. A version no repository gives any more, such as one a security update
    replaced, is judged by the repositories that give its other versions. With none at all, it was
    installed from a file. None if the output is not apt-cache's.
    """
    lines = policy.splitlines()
    if "#installed" not in lines:
        return None
    split = lines.index("#installed")
    origin_of = _repository_origins(lines[:split])
    uncovered: dict[str, str] = {}
    kept: set[str] = set()
    for package, installed, others in _version_tables(lines[split + 1 :]):
        origins = {origin_of.get(source, _UNNAMED) for source in installed or others}
        if origins & covered:
            kept.add(package)
        elif package not in uncovered:
            uncovered[package] = min(origins) if origins else _NO_REPOSITORY
    return {package: origin for package, origin in uncovered.items() if package not in kept}


def _repository_origins(lines: list[str]) -> dict[str, str]:
    """Map each repository, as apt-cache describes it, to the origin of its Release file."""
    origin_of: dict[str, str] = {}
    current = None
    for line in lines:
        if line == "Pinned packages:":
            break
        if found := re.fullmatch(r" +-?\d+ (.+)", line):
            current = found[1]
        elif current and (found := re.fullmatch(r" +release (.*)", line)):
            origin = re.search(r"(?:^|,)o=([^,]*)", found[1])
            origin_of[current] = _label(origin[1]) if origin else _UNNAMED
    return origin_of


def _version_tables(lines: list[str]) -> Iterator[tuple[str, list[str], list[str]]]:
    """For each installed package: its name, the repositories of its installed version, and those
    of its other versions. The dpkg status file is not a repository."""
    package = None
    installed: list[str] = []
    others: list[str] = []
    marked = current = False
    for line in [*lines, "#end:"]:
        if header := re.fullmatch(r"(\S+):", line):
            if package is not None and marked:
                yield package, installed, others
            # A package of a foreign architecture is named like libc6:i386.
            package = header[1].split(":")[0]
            installed, others = [], []
            marked = current = False
        elif version := re.fullmatch(r" (\*\*\*| {3}) \S+ -?\d+", line):
            current = version[1] == "***"
            marked = marked or current
        elif (source := re.fullmatch(r" {6,}-?\d+ (.+)", line)) and source[1] != _DPKG_STATUS:
            (installed if current else others).append(source[1])


def _label(origin: str) -> str:
    """An origin as reports may show it. Servers write it, so keep it short and printable."""
    printable = "".join(character for character in origin if character.isprintable()).strip()
    return printable[:64] or _UNNAMED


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


def _kernels(installed: list[tuple[str, str, str]]) -> tuple[str, ...]:
    """The releases of the installed kernel images, as uname -r gives them.

    linux-image-6.1.0-21-amd64 is 6.1.0-21-amd64. Metapackages that follow the newest kernel, such
    as linux-image-amd64, name no release and are left out.
    """
    releases = set()
    for binary, _, _ in installed:
        if not binary.startswith("linux-image-"):
            continue
        release = binary.removeprefix("linux-image-").removeprefix("unsigned-")
        release = release.removesuffix("-unsigned")
        if release[:1].isdigit():
            releases.add(release)
    return tuple(sorted(releases))


def _order(package: Package) -> tuple[str, str]:
    return package.name, package.version
