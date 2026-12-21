import asyncio
import json
import posixpath
import re

from agent.access import CommandResult, OperatingSystem, Target, commands
from agent.packages.inventory import Inventory
from agent.packages.library_search import LibrarySearch
from agent.packages.package import Package
from agent.packages.package_collector import PackageCollector
from agent.results import Unknown, UnknownError, UnknownReason

# Where Debian's packages, such as mediawiki and zabbix-frontend-php, keep the Composer projects
# they ship. dpkg lists those (VUL-04). Distributions install PHP libraries themselves in
# /usr/share/php, without Composer.
_DISTRIBUTION_PLACES = ("/usr/share/",)
# Composer's vendor/name, upper case included, which Composer took once.
_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]*/[A-Za-z0-9][A-Za-z0-9_.-]*")


class PhpCollector(PackageCollector):
    name = "php"
    label = "PHP packages"

    async def collect(self, target: Target, system: OperatingSystem) -> Inventory:
        """Search the server's library roots for Composer projects (VUL-03).

        Leave out projects installed by the distribution (VUL-04). Report each place that could not
        be searched as an INCOMPLETE unknown, and count the installed.json files that could not be
        read.

        Only the name and version of each package are kept from installed.json, and its contents
        are dropped here (CHK-06).
        """
        roots = target.server.library_roots
        result = await target.session.run(commands.find_php_packages(roots))
        # In a thread: a large server's output takes seconds to read, and the web page answers
        # meanwhile.
        return await asyncio.to_thread(self._inventory, roots, result)

    def _inventory(self, roots: tuple[str, ...], result: CommandResult) -> Inventory:
        search = LibrarySearch.parse(result.stdout)
        if result.exit_code not in (0, 124) and not search.searched:
            detail = f"the search exited with {result.exit_code}"
            raise UnknownError(self.label, UnknownReason.COLLECTION_FAILED, detail)
        packages = set()
        unreadable = 0
        for path, contents in search.files:
            if path.startswith(_DISTRIBUTION_PLACES):
                continue
            entries = _entries(contents)
            if entries is None:
                unreadable += 1
                continue
            vendor = posixpath.dirname(posixpath.dirname(path))
            packages.update(package for entry in entries if (package := _package(entry, vendor)))
        unknowns = search.unknowns(self.label, roots, result.exit_code)
        if unreadable:
            detail = f"{unreadable} installed.json files could not be read"
            unknowns += (Unknown(self.label, UnknownReason.INCOMPLETE, detail),)
        return Inventory(tuple(sorted(packages, key=_order)), unknowns)


def _entries(contents: bytes) -> list[object] | None:
    """The packages of an installed.json, or None if it cannot be read.

    Composer 2 writes {"packages": [...]}, Composer 1 the list alone. A file cut at 1 MiB is not
    JSON, so it cannot be read either.
    """
    try:
        installed = json.loads(contents)
    except (ValueError, RecursionError):
        return None
    if isinstance(installed, dict):
        installed = installed.get("packages", [])
    return installed if isinstance(installed, list) else None


def _package(entry: object, vendor: str) -> Package | None:
    """A package of installed.json, found in the vendor directory that holds it.

    A dev version such as dev-main is kept: it is a branch at some commit, so matching tells it
    apart as a version that cannot be compared if a record names the package.
    """
    if not isinstance(entry, dict):
        return None
    name, version = entry.get("name"), entry.get("version")
    if not isinstance(name, str) or not isinstance(version, str) or not _NAME.fullmatch(name):
        return None
    if not version.strip():
        return None
    return Package("Packagist", name, version.strip(), vendor)


def _order(package: Package) -> tuple[str, str, str]:
    return package.name.lower(), package.version, package.location or ""
