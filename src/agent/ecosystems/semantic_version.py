"""Version order of Go modules and Rust crates: Semantic Versioning 2.0, as npm uses it."""

import re

from agent.ecosystems.npm_version import compare_npm

# GitHub's records name some versions by fewer than three numbers, such as 0.46.
_SHORT = re.compile(r"(v?\d+(?:\.\d+)?)(?=$|[-+])")


def compare_semantic(first: str, second: str) -> int:
    """Negative if the first version is older, 0 if they are equal, positive if newer.

    Missing numbers are zeros. Go's pseudo-versions, such as 0.0.0-20210101000000-abcdef123456, are
    pre-releases whose dates sort them, and +incompatible is ignored as build metadata. Raises
    ValueError for anything else than a semantic version.
    """
    return compare_npm(_full(first.strip()), _full(second.strip()))


def _full(version: str) -> str:
    short = _SHORT.match(version)
    if short is None:
        return version
    numbers = short[1]
    return numbers + ".0" * (2 - numbers.count(".")) + version[len(numbers) :]
