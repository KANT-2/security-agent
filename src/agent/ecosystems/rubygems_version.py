"""Version order of Ruby gems, as RubyGems' Gem::Version defines it."""

import re

# Gem::Version's pattern, without the empty version it also takes for 0. A hyphen is read as
# ".pre.", so a version with one is a pre-release.
_VERSION = re.compile(r"[0-9]+(?:\.[0-9a-zA-Z]+)*(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?")
# Gem::Version splits a version into runs of digits and runs of letters.
_SEGMENT = re.compile(r"[0-9]+|[A-Za-z]+")


def compare_rubygems(first: str, second: str) -> int:
    """Negative if the first version is older, 0 if they are equal, positive if newer.

    A letter makes a pre-release: 1.0.a < 1.0.b1 < 1.0.rc1 < 1.0. Trailing zeros do not count, so
    1.0.0 equals 1. Raises ValueError for anything Gem::Version does not take for a version.
    """
    older, newer = _canonical(first), _canonical(second)
    for index in range(max(len(older), len(newer))):
        one = older[index] if index < len(older) else 0
        other = newer[index] if index < len(newer) else 0
        if one == other:
            continue
        if isinstance(one, str) != isinstance(other, str):
            return -1 if isinstance(one, str) else 1
        return -1 if one < other else 1
    return 0


def _canonical(version: str) -> list[int | str]:
    """Gem::Version#canonical_segments: the numbers before the first letter, then the rest, each
    without its trailing zeros."""
    text = version.strip()
    if not _VERSION.fullmatch(text):
        raise ValueError(f"Not a RubyGems version: {version!r}")
    segments: list[int | str] = [
        int(segment) if segment.isdigit() else segment
        for segment in _SEGMENT.findall(text.replace("-", ".pre."))
    ]
    letter = next(
        (index for index, segment in enumerate(segments) if isinstance(segment, str)),
        len(segments),
    )
    return _trimmed(segments[:letter]) + _trimmed(segments[letter:])


def _trimmed(segments: list[int | str]) -> list[int | str]:
    end = len(segments)
    while end and segments[end - 1] == 0:
        end -= 1
    return segments[:end]
