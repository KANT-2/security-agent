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

# Where Ubuntu and Alpine (/usr/lib/dotnet), Red Hat (/usr/lib64/dotnet) and Microsoft's own
# packages (/usr/share/dotnet) install .NET. Their package managers list those (VUL-04).
_DISTRIBUTION_PLACES = ("/usr/lib/dotnet/", "/usr/lib64/dotnet/", "/usr/share/dotnet/")
# Library types of deps.json that are NuGet packages, compared without regard to case as .NET
# does, with what comes before the package's own name. A self-contained application carries its
# runtime as runtimepack.<package>.
_TYPES = {"package": "", "runtimepack": "runtimepack."}
# A NuGet package ID.
_NAME = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,99}")


class DotnetCollector(PackageCollector):
    name = "dotnet"
    label = ".NET packages"

    async def collect(self, target: Target, system: OperatingSystem) -> Inventory:
        """Search the server's library roots for the deps.json of .NET applications (VUL-03).

        Leave out .NET installed by the distribution (VUL-04). Report each place that could not be
        searched as an INCOMPLETE unknown, and count the deps.json files that could not be read.

        Only the name and version of each package are kept from deps.json, and its contents are
        dropped here (CHK-06). The application's own projects and assemblies it references by file
        are not packages, and are left out.
        """
        roots = target.server.library_roots
        result = await target.session.run(commands.find_dotnet_packages(roots))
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
            libraries = _libraries(contents)
            if libraries is None:
                unreadable += 1
                continue
            folder = posixpath.dirname(path)
            for key, library in libraries.items():
                if package := _package(key, library, folder):
                    packages.add(package)
        unknowns = search.unknowns(self.label, roots, result.exit_code)
        if unreadable:
            detail = f"{unreadable} deps.json files could not be read"
            unknowns += (Unknown(self.label, UnknownReason.INCOMPLETE, detail),)
        return Inventory(tuple(sorted(packages, key=_order)), unknowns)


def _libraries(contents: bytes) -> dict[str, object] | None:
    """The libraries of a deps.json, or None if it cannot be read. One without any lists none."""
    try:
        manifest = json.loads(contents)
    except (ValueError, RecursionError):
        return None
    if not isinstance(manifest, dict):
        return None
    libraries = manifest.get("libraries", {})
    return libraries if isinstance(libraries, dict) else None


def _package(key: str, library: object, folder: str) -> Package | None:
    """The package a library of deps.json names, as Name/Version, in the application's folder."""
    if not isinstance(library, dict) or not isinstance(library.get("type"), str):
        return None
    prefix = _TYPES.get(library["type"].lower())
    name, _, version = key.partition("/")
    if prefix is None or not name.startswith(prefix):
        return None
    name = name.removeprefix(prefix)
    if not _NAME.fullmatch(name) or not version.strip():
        return None
    return Package("NuGet", name, version.strip(), folder)


def _order(package: Package) -> tuple[str, str, str]:
    return package.name.lower(), package.version, package.location or ""
