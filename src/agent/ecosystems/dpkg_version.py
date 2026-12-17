"""Debian package versions, compared as dpkg does (Debian Policy 5.6.12)."""

import re

_VERSION = re.compile(r"(?:(\d+):)?([A-Za-z0-9.+~:-]+?)(?:-([A-Za-z0-9.+~]+))?")


def compare_dpkg(first: str, second: str) -> int:
    """Negative if the first version is older, 0 if equal, positive if newer.

    Raises ValueError for a string that is not a Debian version.
    """
    first_epoch, first_upstream, first_revision = _parse(first)
    second_epoch, second_upstream, second_revision = _parse(second)
    return (
        _sign(first_epoch - second_epoch)
        or _sign(_compare_part(first_upstream, second_upstream))
        or _sign(_compare_part(first_revision, second_revision))
    )


def _parse(version: str) -> tuple[int, str, str]:
    match = _VERSION.fullmatch(version.strip())
    if match is None:
        raise ValueError(f"{version!r} is not a Debian version")
    epoch, upstream, revision = match.groups()
    # A version without a revision compares as revision 0.
    return int(epoch or 0), upstream, revision or "0"


def _order(character: str) -> int:
    if character == "~":
        return -1
    if character.isalpha():
        return ord(character)
    return ord(character) + 256


def _compare_part(first: str, second: str) -> int:
    """dpkg's verrevcmp: non-digit runs by character order, digit runs by value."""
    i = j = 0
    while i < len(first) or j < len(second):
        while (i < len(first) and not first[i].isdigit()) or (
            j < len(second) and not second[j].isdigit()
        ):
            a = _order(first[i]) if i < len(first) and not first[i].isdigit() else 0
            b = _order(second[j]) if j < len(second) and not second[j].isdigit() else 0
            if a != b:
                return a - b
            i, j = i + 1, j + 1
        start = i
        while i < len(first) and first[i].isdigit():
            i += 1
        first_number = int(first[start:i] or 0)
        start = j
        while j < len(second) and second[j].isdigit():
            j += 1
        second_number = int(second[start:j] or 0)
        if first_number != second_number:
            return first_number - second_number
    return 0


def _sign(value: int) -> int:
    return (value > 0) - (value < 0)
