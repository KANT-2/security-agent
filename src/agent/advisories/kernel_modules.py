import json
from collections.abc import Iterable
from functools import cache
from importlib.resources import files

# Files that build into no program of their own. What includes a header is not known from its name,
# but a fix that changes one changes a source file too: those tell (#99).
_HEADERS = (".h",)


def modules_of(changed: Iterable[str]) -> frozenset[str] | None:
    """The kernel modules the source files go into, with _ for - as the kernel writes them.

    None if any of the files is, or may be, in the kernel itself: such code always runs, whatever
    modules are loaded. The table is made from the build files of several kernel releases by
    scripts/kernel_module_map.py, and holds only what every one of them builds as modules alone.
    """
    changed = tuple(changed)
    sources = [file for file in changed if not file.endswith(_HEADERS)]
    if not sources or any("/include/" in f"/{file}" for file in changed):
        return None
    table = _table()
    found: set[str] = set()
    for file in sources:
        modules = table.get(file)
        if modules is None:
            return None
        found |= modules
    return frozenset(found)


@cache
def _table() -> dict[str, frozenset[str]]:
    data = json.loads(files("agent.advisories").joinpath("kernel_modules.json").read_text("utf-8"))
    return {
        f"{folder}/{name}": frozenset(modules.split())
        for folder, groups in data["folders"].items()
        for modules, names in groups.items()
        for name in names
    }
