"""Telling what an upgrade changes from the two versions alone (#60). No model takes part."""

import re

from agent.remediation.change_kind import ChangeKind

# Distributions whose versions carry a revision after the last hyphen: Debian's revision, the
# release of an RPM and Alpine's -rN.
_WITH_REVISION = (
    "Debian",
    "Ubuntu",
    "Red Hat",
    "Rocky Linux",
    "AlmaLinux",
    "SUSE",
    "openSUSE",
    "Alpine",
)
_EPOCH = re.compile(r"(\d+):(.+)")
_NUMBERS = re.compile(r"\d+")


def change_kind(ecosystem: str, installed: str, fixed: str | None) -> ChangeKind:
    """What changes from `installed` to `fixed` in an OSV ecosystem such as Debian:12 or PyPI."""
    if not fixed or not installed or fixed == installed:
        return ChangeKind.UNKNOWN
    if ecosystem.partition(":")[0] in _WITH_REVISION:
        first, second = _split(installed), _split(fixed)
        if first[:2] == second[:2]:
            return ChangeKind.PATCH
        if first[0] != second[0]:
            # A new epoch restarts the numbering: the versions cannot be compared by number.
            return ChangeKind.MAJOR
        upstream = first[1], second[1]
    else:
        upstream = installed, fixed
    return _upstream_change(*upstream)


def _split(version: str) -> tuple[str, str, str]:
    """The epoch, upstream version and revision of a distribution's version."""
    epoch, rest = "0", version
    if found := _EPOCH.fullmatch(version):
        epoch, rest = found[1], found[2]
    upstream, hyphen, revision = rest.rpartition("-")
    if not hyphen:
        return epoch, rest, ""
    return epoch, upstream, revision


def _upstream_change(installed: str, fixed: str) -> ChangeKind:
    first, second = _NUMBERS.findall(installed), _NUMBERS.findall(fixed)
    if not first or not second:
        return ChangeKind.UNKNOWN
    if int(first[0]) != int(second[0]):
        return ChangeKind.MAJOR
    # Below 1.0 a new minor version may break as a major one does (semver).
    if int(first[0]) == 0 and first[1:2] and second[1:2] and int(first[1]) != int(second[1]):
        return ChangeKind.MAJOR
    return ChangeKind.UPSTREAM
