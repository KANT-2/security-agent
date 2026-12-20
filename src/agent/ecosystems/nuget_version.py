"""Version order of NuGet packages, as NuGet.Versioning defines it: Semantic Versioning 2.0 with
up to four numbers, and labels compared without regard to case."""

import re

_VERSION = re.compile(
    r"(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:\.(\d+))?"
    r"(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?",
    re.ASCII,
)


def compare_nuget(first: str, second: str) -> int:
    """Negative if the first version is older, 0 if they are equal, positive if newer.

    Missing numbers are zeros, so 1.0 equals 1.0.0.0. A pre-release such as 1.0.0-rc.1 is older
    than 1.0.0, and 1.0.0-RC.1 equals it. Metadata after + is ignored. Raises ValueError for
    anything else than a NuGet version.
    """
    older, newer = _parse(first), _parse(second)
    if older[0] != newer[0]:
        return -1 if older[0] < newer[0] else 1
    return _compare_labels(older[1], newer[1])


def _parse(version: str) -> tuple[tuple[int, ...], tuple[str, ...] | None]:
    found = _VERSION.fullmatch(version.strip())
    if found is None:
        raise ValueError(f"Not a NuGet version: {version!r}")
    numbers = tuple(int(number or 0) for number in found.groups()[:4])
    label = found[5]
    return numbers, tuple(label.lower().split(".")) if label else None


def _compare_labels(first: tuple[str, ...] | None, second: tuple[str, ...] | None) -> int:
    """A release is newer than any of its pre-releases. Numeric parts are older than others, and a
    longer label wins when all before are equal."""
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
