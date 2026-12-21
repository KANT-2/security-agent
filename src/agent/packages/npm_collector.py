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

# Where Debian and Ubuntu install the node-* packages. dpkg lists those (VUL-04).
_DISTRIBUTION_PLACES = ("/usr/share/nodejs/", "/usr/lib/nodejs/")
# Names the npm registry takes, upper case included, which it took once.
_NAME = re.compile(r"(@[A-Za-z0-9._~-]+/)?[A-Za-z0-9._~-]{1,214}")


class NpmCollector(PackageCollector):
    name = "npm"
    label = "npm packages"

    async def collect(self, target: Target, system: OperatingSystem) -> Inventory:
        """Search the server's library roots, including nested node_modules (VUL-03).

        Leave out packages installed by the distribution (VUL-04). Report each place that could not
        be searched as an INCOMPLETE unknown.

        Only the name and version are kept from each package.json, and its contents are dropped
        here (CHK-06).
        """
        roots = target.server.library_roots
        result = await target.session.run(commands.find_npm_packages(roots))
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
            try:
                manifest = json.loads(contents)
            except (ValueError, RecursionError):
                unreadable += 1
                continue
            if package := _package(path, manifest):
                packages.add(package)
        unknowns = search.unknowns(self.label, roots, result.exit_code)
        if unreadable:
            detail = f"{unreadable} package.json files could not be read"
            unknowns += (Unknown(self.label, UnknownReason.INCOMPLETE, detail),)
        return Inventory(tuple(sorted(packages, key=_order)), unknowns)


def _package(path: str, manifest: object) -> Package | None:
    """The package of a package.json, found in the node_modules that holds it.

    A package without a version, such as a workspace's own, has no release to match.
    """
    if not isinstance(manifest, dict):
        return None
    name, version = manifest.get("name"), manifest.get("version")
    if not isinstance(name, str) or not isinstance(version, str) or not _NAME.fullmatch(name):
        return None
    folder = posixpath.dirname(posixpath.dirname(path))
    if posixpath.basename(folder).startswith("@"):
        folder = posixpath.dirname(folder)
    return Package("npm", name, version.strip(), folder)


def _order(package: Package) -> tuple[str, str, str]:
    return package.name, package.version, package.location or ""
