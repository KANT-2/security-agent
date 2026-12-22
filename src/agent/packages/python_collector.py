import asyncio
import posixpath
import re

from packaging.version import InvalidVersion, Version

from agent.access import CommandResult, OperatingSystem, Target, commands
from agent.packages.inventory import Inventory
from agent.packages.library_search import LibrarySearch
from agent.packages.package import Package
from agent.packages.package_collector import PackageCollector
from agent.packages.root_library_names import with_root_names
from agent.results import UnknownError, UnknownReason

# Where distributions install Python packages. Their package managers list those, and the
# distribution's data covers them (VUL-04).
_DISTRIBUTION_PLACES = re.compile(r"/usr/lib(64)?/python3[^/]*/.*")
# What pip and uv write to INSTALLER. A package they installed among the distribution's is not
# the distribution's.
_INSTALLERS = frozenset({"pip", "uv"})
# How many hyphens of a folder's name may start its version. Installers write the hyphens of a name
# as underscores, so a real folder has a few at most, and trying each of many takes long (SEC-06).
_MOST_HYPHENS = 20


class PythonCollector(PackageCollector):
    name = "python"
    label = "Python packages"

    async def collect(self, target: Target, system: OperatingSystem) -> Inventory:
        """Search the server's library roots, including every virtual environment (VUL-03).

        Leave out packages installed by the distribution (VUL-04). Report each place that could not
        be searched as an INCOMPLETE unknown. In folders the scan account may not read, look for
        names as root if the user allowed it (SRV-05).
        """
        roots = target.server.library_roots
        result = await target.session.run(commands.find_python_packages(roots))
        # In threads: a large server's output takes seconds to read, and the web page answers
        # meanwhile.
        search = await asyncio.to_thread(LibrarySearch.parse, result.stdout)
        if search.denied:
            search = await with_root_names(
                target, search, lambda path: path.endswith((".dist-info", ".egg-info"))
            )
        return await asyncio.to_thread(self._inventory, roots, result, search)

    def _inventory(
        self, roots: tuple[str, ...], result: CommandResult, search: LibrarySearch
    ) -> Inventory:
        if result.exit_code not in (0, 124) and not search.searched:
            detail = f"the search exited with {result.exit_code}"
            raise UnknownError(self.label, UnknownReason.COLLECTION_FAILED, detail)
        packages = set()
        for line in search.found:
            path, _, installer = line.partition("\t")
            if _DISTRIBUTION_PLACES.fullmatch(path) and installer.strip() not in _INSTALLERS:
                continue
            if package := _package(path):
                packages.add(package)
        unknowns = search.unknowns(self.label, roots, result.exit_code)
        return Inventory(tuple(sorted(packages, key=_order)), unknowns)


def _package(path: str) -> Package | None:
    """The package a metadata folder belongs to, such as requests-2.31.0.dist-info.

    Old setuptools added the Python version to egg-info folders, as simplejson-3.8.0-py2.7. A
    folder with no version is a project checked out for development, which has no release.
    """
    folder = posixpath.basename(path)
    stem = folder.removesuffix(".dist-info").removesuffix(".egg-info")
    if stem == folder:
        return None
    stem = re.sub(r"-py\d+(\.\d+)*(-.+)?$", "", stem)
    # Names may hold hyphens when the folder was not written by the standard: the version is the
    # first part after a hyphen that is one.
    parts = stem.split("-", _MOST_HYPHENS)
    for split in range(1, len(parts)):
        version = "-".join(parts[split:])
        try:
            Version(version)
        except InvalidVersion:
            continue
        return Package("PyPI", "-".join(parts[:split]), version, posixpath.dirname(path))
    return None


def _order(package: Package) -> tuple[str, str, str]:
    return package.name.lower(), package.version, package.location or ""
