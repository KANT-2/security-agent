import asyncio
import re
from collections.abc import Mapping

from agent.access import ContainerLists, OperatingSystem, Target, commands
from agent.ecosystems import distro_ecosystem
from agent.packages.apk_collector import KERNEL_FLAVORS, parse_installed
from agent.packages.dpkg_collector import ABSENT
from agent.packages.inventory import Inventory
from agent.packages.listing_error import unreadable_entries
from agent.packages.outside_package import PROGRAM, OutsidePackage
from agent.packages.package import Package
from agent.packages.package_collector import PackageCollector
from agent.results import Unknown, UnknownError, UnknownReason

# How the place of a package in a container begins: `container web (nginx:1.25)`.
CONTAINER = "container "
_ROOT = UnknownReason.ROOT_REQUIRED
_NOT_READ = "containers and images"
_BESIDES = "in containers, besides distribution packages"
_BESIDES_WHAT = (
    "language libraries, programs outside the package manager, stopped containers and images"
)
_ELSEWHERE = "containers whose storage is not where it is looked for"
_NO_LIST = "containers without a package list that can be read"
_FROM_ELSEWHERE = "packages of other repositories in containers"

_RUNTIMES = {
    "/var/lib/docker": "Docker",
    "/var/lib/containers": "Podman",
    "/run/containerd/containerd.sock": "containerd",
}
_DPKG = "var/lib/dpkg/status"
_APK = ("lib/apk/db/installed", "usr/lib/apk/db/installed")
_OS_RELEASE = ("usr/lib/os-release", "etc/os-release")

# A container runs the server's kernel: these are kernel files that images hold for building.
_KERNEL_FILES = re.compile(r"linux-(libc-dev|headers|image|modules|source|tools|kbuild)\b.*")
# What versions of other repositories than the distribution's hold: the codename or the release they
# were built for, or the repository's own mark. A container has no list of the repositories that
# can be read, so this stands for it. Backports are not in the distribution's advisories either.
_OTHER_REPOSITORY = re.compile(
    r"~(buster|bullseye|bookworm|trixie|forky|focal|jammy|noble|plucky|questing|resolute)\b"
    r"|~(debian|ubuntu)\.|pgdg|\+maria~|nodesource|~bpo|deb\.sury\.org"
)
# Packages of other repositories that hold the upstream version of a program NVD is asked for
# (#108): those of nginx.org, PGDG and MariaDB, which the official images install.
_PROGRAMS = (
    (re.compile(r"nginx"), "nginx"),
    (re.compile(r"postgresql-\d+"), "postgres"),
    (re.compile(r"mariadb-server"), "mariadb"),
)
# A package's name, which containers write: reports show those of other repositories (SEC-06).
_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9+._-]{0,255}")
_SOURCE = re.compile(rf"({_NAME.pattern})(?: \((\S+)\))?")
# How many names an entry shows before it only counts the rest.
_SHOWN = 10


class ContainerCollector(PackageCollector):
    """The distribution packages in running containers."""

    name = "containers"
    label = "Packages in containers"

    async def collect(self, target: Target, system: OperatingSystem) -> Inventory:
        """List the packages of each running container, if the user allowed it (CHK-07, #200).

        The place of each is its container, so it is never taken for a package of the server. Only
        dpkg's and apk's lists can be read: rpm's is a database. Kernel packages are left out, as a
        container runs the server's kernel.

        What cannot be read for want of a sudo rule or the user's leave is not covered, and does not
        make the server unknown: that is how servers with containers were decided on (2026-12-17).
        A reading that was allowed and failed is unknown (CHK-04).
        """
        result = await target.session.run(commands.list_containers())
        if result.exit_code != 0:
            detail = f"the listing exited with {result.exit_code}"
            raise UnknownError(self.label, UnknownReason.COLLECTION_FAILED, detail)
        listed = [line.partition("\t") for line in result.stdout.split("\n")]
        runtimes = ", ".join(_RUNTIMES[p] for kind, _, p in listed if p in _RUNTIMES)
        mounts = [path for kind, _, path in listed if kind == "mount"]
        lists = await ContainerLists.read(target.root, target.server.name, mounts)
        return await asyncio.to_thread(self._inventory, runtimes, lists)

    def _inventory(self, runtimes: str, lists: ContainerLists) -> Inventory:
        packages: set[Package] = set()
        outside: set[OutsidePackage] = set()
        unknowns: list[Unknown] = []
        other: list[str] = []
        without: list[str] = []
        unreadable = 0
        for container, files in sorted(lists.files.items()):
            try:
                found, programs, left, skipped = _packages(container, files)
            except UnknownError as error:
                without.append(f"{container}: {error.unknown.detail}")
                continue
            packages |= found
            outside |= programs
            unreadable += skipped
            other += [f"{name} in {container}" for name in left]
        if lists.files:
            unknowns.append(_not_covered(_BESIDES, [_BESIDES_WHAT]))
        denied = [each.detail for each in lists.failed if each.reason is _ROOT]
        if denied:
            detail = f"running containers need root ({denied[0]})"
            unknowns.append(
                _not_covered(_NOT_READ, [f"{runtimes}: {detail}" if runtimes else detail])
            )
        elif runtimes and not lists.files:
            unknowns.append(_not_covered(_NOT_READ, [runtimes]))
        if lists.elsewhere:
            unknowns.append(_not_covered(_ELSEWHERE, [str(lists.elsewhere)]))
        if without:
            unknowns.append(_not_covered(_NO_LIST, without))
        if other:
            unknowns.append(_not_covered(_FROM_ELSEWHERE, other))
        unknowns += unreadable_entries(self.label, "the package lists", unreadable)
        if lists.incomplete:
            detail = "some files in containers could not be read"
            unknowns.append(Unknown(self.label, UnknownReason.INCOMPLETE, detail))
        unknowns += [each for each in lists.failed if each.reason is not _ROOT]
        return Inventory(
            tuple(sorted(packages, key=lambda p: (p.location or "", p.name, p.version))),
            tuple(unknowns),
            outside=tuple(sorted(outside, key=lambda p: (p.origin, p.name))),
        )


def _packages(
    container: str, files: Mapping[str, tuple[str, ...]]
) -> tuple[set[Package], set[OutsidePackage], list[str], int]:
    """The distribution's packages, the programs NVD is asked for, the names of the others,
    and how many entries could not be read.

    Raises UnknownError if the container's distribution or its packages cannot be told.
    """
    place = f"{CONTAINER}{container}"
    told = next((files[name] for name in _OS_RELEASE if name in files), None)
    if told is None:
        raise UnknownError(place, UnknownReason.NO_ADVISORY_DATA, "no distribution")
    fields = dict(line.split("=", 1) for line in told if "=" in line)
    distro, version = (fields.get(k, "").strip("\"' ") for k in ("ID", "VERSION_ID"))
    if not all(re.fullmatch(r"[A-Za-z0-9._-]{0,64}", each) for each in (distro, version)):
        raise UnknownError(place, UnknownReason.NO_ADVISORY_DATA, "no distribution")
    system = OperatingSystem(distro.lower(), version, f"{distro} {version}".strip(), "")
    ecosystem = distro_ecosystem(system)
    release = ecosystem.osv_names(system)[0]
    if _DPKG in files:
        installed, unreadable = _dpkg(files[_DPKG])
    else:
        apk = next((files[name] for name in _APK if name in files), ())
        entries, unreadable = parse_installed("\n".join(apk))
        installed = [
            (origin, version, origin, version)
            for _, version, origin in entries
            if origin.removeprefix("linux-") not in KERNEL_FLAVORS
        ]
    if not installed:
        raise UnknownError(place, UnknownReason.NOT_COVERED, "its list, such as rpm's, is not read")
    packages: set[Package] = set()
    outside: set[OutsidePackage] = set()
    left: set[str] = set()
    for binary, version, source, source_version in installed:
        if not _OTHER_REPOSITORY.search(version):
            packages.add(Package(release, ecosystem.normalize(source), source_version, place))
        elif program := next((p for name, p in _PROGRAMS if name.fullmatch(binary)), None):
            outside.add(OutsidePackage(PROGRAM, program, version, place))
        else:
            left.add(binary)
    return packages, outside, sorted(left), unreadable


def _dpkg(lines: tuple[str, ...]) -> tuple[list[tuple[str, str, str, str]], int]:
    """Name, version, source and the source's version of each installed package of dpkg's status,
    and how many entries of it could not be read."""
    installed = []
    unreadable = 0
    entry: dict[str, str] = {}
    for line in (*lines, "Package:"):
        key, _, value = line.partition(":")
        if key == "Package":
            name, version = entry.get("Package", ""), entry.get("Version", "")
            state = entry.get("Status", "").split()[-1:]
            # Source: glibc, or Source: glibc (2.36-9) if its version is another.
            source = _SOURCE.fullmatch(entry.get("Source", "") or name)
            if not entry or (state and state[0] in ABSENT) or _KERNEL_FILES.fullmatch(name):
                pass
            elif state and version and source and _NAME.fullmatch(name):
                installed.append((name, version, source[1], source[2] or version))
            else:
                unreadable += 1
            entry = {}
        entry[key] = value.strip()
    return installed, unreadable


def _not_covered(subject: str, names: list[str]) -> Unknown:
    shown = ", ".join(names[:_SHOWN])
    rest = len(names) - _SHOWN
    detail = f"{shown} and {rest} more" if rest > 0 else shown
    return Unknown(subject, UnknownReason.NOT_COVERED, detail)
