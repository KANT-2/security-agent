"""Reading what a package manager's simulated install would change (#60).

Each function takes the output of one package manager and returns the packages it would install,
upgrade and remove, by name. The output comes from a test container, never from a server.
"""

import json
import re

Changes = tuple[tuple[str, ...], tuple[str, ...], tuple[str, ...]]


def apt_changes(output: str) -> Changes:
    """apt-get install -s: `Inst name [old] (new ...)`, `Inst name (new ...)`, `Remv name [old]`."""
    installed, upgraded, removed = [], [], []
    for line in output.splitlines():
        if found := re.match(r"Inst (\S+) (\[)?", line):
            (upgraded if found[2] else installed).append(found[1])
        elif found := re.match(r"Remv (\S+)", line):
            removed.append(found[1])
    return tuple(installed), tuple(upgraded), tuple(removed)


_DNF_SECTIONS = {
    "installing": 0,
    "installing dependencies": 0,
    "installing weak dependencies": 0,
    "upgrading": 1,
    "upgrading dependencies": 1,
    "downgrading": 1,
    "removing": 2,
    "removing dependent packages": 2,
    "removing unused dependencies": 2,
}


def dnf_changes(output: str) -> Changes:
    """dnf install --assumeno: a table of sections such as `Installing:` and `Removing:`."""
    changes: tuple[list[str], list[str], list[str]] = ([], [], [])
    section: int | None = None
    for line in output.splitlines():
        heading = line.strip().rstrip(":").lower()
        if line and not line[0].isspace():
            section = _DNF_SECTIONS.get(heading) if line.rstrip().endswith(":") else None
            continue
        if section is not None and (name := line.split()) and not line.startswith("     "):
            changes[section].append(name[0])
    installed, upgraded, removed = changes
    return tuple(installed), tuple(upgraded), tuple(removed)


_ZYPPER_SECTIONS = {"NEW": 0, "UPGRADED": 1, "DOWNGRADED": 1, "REMOVED": 2}


def zypper_changes(output: str) -> Changes:
    """zypper install --dry-run: `The following N packages are going to be REMOVED:` and names."""
    changes: tuple[list[str], list[str], list[str]] = ([], [], [])
    section: int | None = None
    for line in output.splitlines():
        if found := re.match(r"The following .*?(NEW|UPGRADED|DOWNGRADED|REMOVED)\b", line):
            section = _ZYPPER_SECTIONS[found[1]]
        elif section is not None and line.startswith(" ") and line.strip():
            changes[section].extend(line.split())
        else:
            section = None
    installed, upgraded, removed = changes
    return tuple(installed), tuple(upgraded), tuple(removed)


def apk_changes(output: str) -> Changes:
    """apk add --simulate: `(1/3) Installing name (ver)`, `Upgrading`, `Purging`."""
    installed, upgraded, removed = [], [], []
    for line in output.splitlines():
        if found := re.match(r"\(\d+/\d+\) (Installing|Upgrading|Downgrading|Purging) (\S+)", line):
            kind = found[1]
            target = (
                installed if kind == "Installing" else removed if kind == "Purging" else upgraded
            )
            target.append(found[2])
    return tuple(installed), tuple(upgraded), tuple(removed)


def pip_changes(output: str) -> Changes:
    """pip install --dry-run --report -: a JSON report whose `install` lists what it would install.

    Raises ValueError when the report cannot be read.
    """
    report = json.loads(output)
    names = tuple(item["metadata"]["name"] for item in report.get("install", []))
    return names, (), ()


def npm_changes(output: str) -> Changes:
    """npm install --dry-run: `add name version`, `change name a => b`, `remove name version`."""
    installed, upgraded, removed = [], [], []
    for line in output.splitlines():
        if found := re.match(r"(add|change|remove) (\S+)", line):
            {"add": installed, "change": upgraded, "remove": removed}[found[1]].append(found[2])
    return tuple(installed), tuple(upgraded), tuple(removed)
