"""RPM package versions, compared as rpm does (rpmvercmp, with epoch and release)."""

import re

_EVR = re.compile(r"(?:(\d+):)?([^:-]+)(?:-([^:-]+))?")
_SEGMENT = re.compile(r"\d+|[A-Za-z]+")


def compare_rpm(first: str, second: str) -> int:
    """Negative if the first version is older, 0 if equal, positive if newer.

    Versions are [epoch:]version[-release]. A missing epoch is 0. When only one side has a
    release, releases are not compared, as rpm does. Raises ValueError for anything else.
    """
    first_epoch, first_version, first_release = _parse(first)
    second_epoch, second_version, second_release = _parse(second)
    if first_epoch != second_epoch:
        return 1 if first_epoch > second_epoch else -1
    result = _rpmvercmp(first_version, second_version)
    if result or first_release is None or second_release is None:
        return result
    return _rpmvercmp(first_release, second_release)


def _parse(evr: str) -> tuple[int, str, str | None]:
    match = _EVR.fullmatch(evr.strip())
    if match is None:
        raise ValueError(f"{evr!r} is not an RPM version")
    epoch, version, release = match.groups()
    return int(epoch or 0), version, release


def _rpmvercmp(first: str, second: str) -> int:
    """rpm's rpmvercmp from rpm 4.15 on, with tilde and caret."""
    if first == second:
        return 0
    i = j = 0
    while i < len(first) or j < len(second):
        while i < len(first) and not _separator_free(first[i]):
            i += 1
        while j < len(second) and not _separator_free(second[j]):
            j += 1
        a = first[i] if i < len(first) else ""
        b = second[j] if j < len(second) else ""
        # A tilde sorts before everything, even the end of the string.
        if a == "~" or b == "~":
            if a != "~":
                return 1
            if b != "~":
                return -1
            i, j = i + 1, j + 1
            continue
        # A caret sorts after the end of the string and before everything else.
        if a == "^" or b == "^":
            if not a:
                return -1
            if not b:
                return 1
            if a != "^":
                return 1
            if b != "^":
                return -1
            i, j = i + 1, j + 1
            continue
        if not (a and b):
            break
        first_segment = _SEGMENT.match(first, i)
        second_segment = _SEGMENT.match(second, j)
        assert first_segment is not None
        numeric = first[i].isdigit()
        if second_segment is None or second[j].isdigit() != numeric:
            # A numeric segment is newer than an alphabetic one.
            return 1 if numeric else -1
        x, y = first_segment.group(), second_segment.group()
        if numeric:
            x, y = x.lstrip("0"), y.lstrip("0")
            if len(x) != len(y):
                return 1 if len(x) > len(y) else -1
        if x != y:
            return 1 if x > y else -1
        i, j = first_segment.end(), second_segment.end()
    if i >= len(first) and j >= len(second):
        return 0
    return -1 if i >= len(first) else 1


def _separator_free(character: str) -> bool:
    return (character.isascii() and character.isalnum()) or character in "~^"
