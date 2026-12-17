"""Version order of npm packages, as Semantic Versioning 2.0 defines it."""

import re

_SEMVER = re.compile(
    r"v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+[0-9A-Za-z.-]+)?"
)


def compare_npm(first: str, second: str) -> int:
    """Negative if the first version is older, 0 if they are equal, positive if newer.

    A pre-release such as 1.0.0-rc.1 is older than 1.0.0. Build metadata after + is ignored.
    Raises ValueError for anything else than a semantic version.
    """
    older, newer = _parse(first), _parse(second)
    if older[:3] != newer[:3]:
        return -1 if older[:3] < newer[:3] else 1
    return _compare_prerelease(older[3], newer[3])


def _parse(version: str) -> tuple[int, int, int, tuple[str, ...] | None]:
    found = _SEMVER.fullmatch(version.strip())
    if found is None:
        raise ValueError(f"Not a semantic version: {version!r}")
    major, minor, patch, prerelease = found.groups()
    identifiers = tuple(prerelease.split(".")) if prerelease else None
    return int(major), int(minor), int(patch), identifiers


def _compare_prerelease(first: tuple[str, ...] | None, second: tuple[str, ...] | None) -> int:
    """A release is newer than any of its pre-releases. Numeric identifiers are older than
    alphanumeric ones, and a longer list wins when all before are equal."""
    if first is None or second is None:
        return (first is None) - (second is None)
    for one, other in zip(first, second, strict=False):
        if one.isdigit() and other.isdigit():
            if int(one) != int(other):
                return -1 if int(one) < int(other) else 1
        elif one.isdigit() or other.isdigit():
            return -1 if one.isdigit() else 1
        elif one != other:
            return -1 if one < other else 1
    return (len(first) > len(second)) - (len(first) < len(second))
