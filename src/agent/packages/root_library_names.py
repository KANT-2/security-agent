import posixpath
import re
from collections.abc import Callable
from dataclasses import replace

from agent.access import RootRequest, Target, commands
from agent.packages.library_search import LibrarySearch
from agent.results import UnknownError

# How the user's leave to look for library names as root is asked and kept (SRV-05). One decision
# covers every search place of the server.
FACT = "library names"
SOURCE = "names of Python packages and Ruby gems in folders the scan account cannot read"

# Below /usr, but for /usr/local, a name does not tell whether the distribution installed it.
_DISTRIBUTION = re.compile(r"/usr/(?!local(/|$)).*")


def library_names_request(server: str) -> RootRequest:
    """What the user decides on to let scans look for library names as root on `server`."""
    return RootRequest(server, FACT, SOURCE)


async def with_root_names(
    target: Target, search: LibrarySearch, wanted: Callable[[str], bool]
) -> LibrarySearch:
    """Look as root into the directories the search could not read, for names alone (SRV-05, #5).

    Adds the paths there that are `wanted`, and takes away the directories that were looked into.
    A directory stays denied without its search place's sudo rule, without the user's leave, or if
    root could not look into all of it (CHK-04). A place that is a link is not followed as root, so
    what was denied below it stays denied too.
    """
    denied = {path for path in search.denied if not _DISTRIBUTION.fullmatch(path)}
    left = set(search.denied)
    found: set[str] = set()
    request = library_names_request(target.server.name)
    for root in target.server.library_roots:
        below = {path for path in denied & left if _within(path, posixpath.normpath(root))}
        if not below:
            continue
        try:
            command = commands.root_library_names(root)
            result = await target.root.run(request, command)
        except (ValueError, UnknownError):
            continue
        errors = LibrarySearch.parse(result.stderr)
        if errors.failed or (result.exit_code != 0 and not errors.denied):
            continue
        for path in result.stdout.split("\0"):
            if wanted(path) and any(_within(path, folder) for folder in below):
                found.add(path)
        left -= below
        left |= {path for path in errors.denied if any(_within(path, each) for each in below)}
    # Parsing again leaves out the paths that cannot be kept, and counts them (SEC-06).
    usable = LibrarySearch.parse("\n".join(path for path in found if "\n" not in path))
    skipped = usable.skipped + sum("\n" in path for path in found)
    return replace(
        search,
        found=tuple(dict.fromkeys((*search.found, *sorted(usable.found)))),
        denied=tuple(sorted(left)),
        skipped=search.skipped + skipped,
    )


def _within(path: str, folder: str) -> bool:
    return path == folder or path.startswith(folder.rstrip("/") + "/")
