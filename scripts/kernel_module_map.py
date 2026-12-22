"""Make src/agent/advisories/kernel_modules.json: which modules each kernel source file goes into.

Run it by hand for new kernel releases, on their build files only (#99):

    python scripts/kernel_module_map.py FOLDER...

Each folder holds the Makefile, Kbuild and Kconfig files of one release, and beside it, FOLDER.list
names every file of the release. A source file is in the result only if every release that has it
builds it into modules alone. One that any release builds into the kernel itself, or whose build
this cannot read, is left out: nothing is then said of it, rather than something wrong.
"""

import json
import re
import sys
from collections import defaultdict
from pathlib import Path, PurePosixPath
from posixpath import normpath

OUT = Path(__file__).parents[1] / "src/agent/advisories/kernel_modules.json"
CORE = "(kernel)"
ASSIGNMENT = re.compile(r"^\s*([\w./-]*(?:\$\((?:CONFIG_\w+)\))?)\s*[:+?]?=\s*(.*)$")
TARGET = re.compile(r"^([\w.-]+?)-(y|m|objs|\$\((CONFIG_\w+)\))$")
# Every kind of file one object can be made from.
SOURCES = (".c", ".S", ".rs")


def options(folder: Path) -> tuple[set[str], set[str]]:
    """The options that can be a module, and those that any Kconfig file says cannot."""
    tristate, other = set(), set()
    for path in folder.rglob("Kconfig*"):
        name = None
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            if found := re.match(r"\s*(?:menu)?config\s+(\w+)\s*$", line):
                name = found[1]
            elif name and (
                found := re.match(r"\s*(?:def_)?(tristate|bool|int|hex|string)\b", line)
            ):
                (tristate if found[1] == "tristate" else other).add(f"CONFIG_{name}")
                name = None
    return tristate - other, other


def assignments(text: str) -> dict[str, list[str]]:
    """Every value given to each variable, whatever the condition it is given under."""
    values: dict[str, list[str]] = defaultdict(list)
    for line in re.sub(r"\\\n", " ", text).splitlines():
        if line.startswith("\t"):
            continue
        if found := ASSIGNMENT.match(line.split("#")[0]):
            values[found[1]] += found[2].split()
    return values


def release(folder: Path) -> tuple[dict[str, set[str]], set[str]]:
    """The modules of each source file, CORE among them if it goes into the kernel itself."""
    files = set(folder.with_name(f"{folder.name}.list").read_text().split())
    modules, _ = options(folder)
    found: dict[str, set[str]] = defaultdict(set)

    def sources(place: str, stem: str) -> list[str]:
        name = normpath(f"{place}/{stem}")
        return [f"{name}{kind}" for kind in SOURCES if f"{name}{kind}" in files]

    for directory in sorted({path.parent for path in folder.rglob("*") if path.is_file()}):
        chosen = next(
            (directory / n for n in ("Kbuild", "Makefile") if (directory / n).is_file()), None
        )
        if chosen is None:
            continue
        place = str(PurePosixPath(directory.relative_to(folder)))
        values = assignments(chosen.read_text(encoding="utf-8", errors="replace"))
        parts: dict[str, list[str]] = defaultdict(list)
        objects: dict[str, set[bool]] = defaultdict(set)
        for name, members in values.items():
            target = TARGET.match(name)
            if target is None:
                continue
            stem, option = target[1], target[3]
            objs = [m[:-2] for m in members if m.endswith(".o")]
            if stem in ("obj", "lib"):
                module = stem == "obj" and (target[2] == "m" or option in modules)
                for each in objs:
                    objects[each].add(module)
            else:
                parts[stem] += objs
        for name, kinds in objects.items():
            goes_to = {
                PurePosixPath(name).name.replace("-", "_") if kind else CORE for kind in kinds
            }
            for stem in parts.get(name) or [name]:
                for source in sources(place, stem):
                    found[source] |= goes_to
            # Kbuild adds the file of the module's own name only when no parts are named.
    return found, files


def main(folders: list[str]) -> None:
    merged: dict[str, set[str]] = defaultdict(set)
    seen: dict[str, int] = defaultdict(int)
    built: dict[str, int] = defaultdict(int)
    for folder in folders:
        found, files = release(Path(folder))
        for file in files:
            if file.endswith(SOURCES):
                seen[file] += 1
        for file, modules in found.items():
            merged[file] |= modules
            built[file] += 1
    kept = {
        file: modules
        for file, modules in merged.items()
        if CORE not in modules and built[file] == seen[file]
    }
    by_folder: dict[str, dict[str, set[str]]] = defaultdict(dict)
    for file, modules in kept.items():
        path = PurePosixPath(file)
        by_folder[str(path.parent)][path.name] = modules
    # {folder: {modules: [files]}}, as most files of a folder share a module.
    result = {}
    for folder, names in sorted(by_folder.items()):
        groups: dict[str, list[str]] = defaultdict(list)
        for name, modules in sorted(names.items()):
            groups[" ".join(sorted(modules))].append(name)
        result[folder] = dict(sorted(groups.items()))
    releases = [Path(folder).name for folder in folders]
    lines = ",\n".join(
        f"{json.dumps(k)}:{json.dumps(v, separators=(',', ':'))}" for k, v in result.items()
    )
    OUT.write_text(f'{{"releases":{json.dumps(releases)},"folders":{{\n{lines}\n}}}}\n')
    print(f"{len(kept)} of {len(seen)} source files, {OUT.stat().st_size} bytes")


if __name__ == "__main__":
    main(sys.argv[1:])
