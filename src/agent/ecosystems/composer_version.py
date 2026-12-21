"""Version order of PHP packages, as Composer defines it.

Composer's VersionParser::normalize brings a version to four numbers and a stability, such as
1.2.0.0-RC1, and Composer compares those with PHP's version_compare.
"""

import re
from itertools import pairwise

# VersionParser's patterns, possessive as Composer writes them: a version from a server must not
# make the match backtrack for long. The modifier is a stability with its number, then a dev flag;
# dev versions are refused before it is used.
_MODIFIER = r"[._-]?(?:(stable|beta|b|RC|alpha|a|patch|pl|p)((?:[.-]?\d+)*+)?)?([.-]?dev)?"
_FLAGS = re.IGNORECASE | re.ASCII
_CLASSICAL = re.compile(r"v?(\d{1,5})(\.\d++)?(\.\d++)?(\.\d++)?" + _MODIFIER, _FLAGS)
_DATE = re.compile(r"v?(\d{4}(?:[.:-]?\d{2}){1,6}(?:[.:-]?\d{1,3}){0,2})" + _MODIFIER, _FLAGS)
_STABILITIES = {"a": "alpha", "b": "beta", "p": "patch", "pl": "patch", "rc": "RC"}
# version_compare's order of the words in a version. A word that starts with none of them comes
# before all, and a number stands for #.
_WORDS = (
    ("dev", 0),
    ("alpha", 1),
    ("a", 1),
    ("beta", 2),
    ("b", 2),
    ("RC", 3),
    ("rc", 3),
    ("#", 4),
    ("pl", 5),
    ("p", 5),
)


def compare_composer(first: str, second: str) -> int:
    """Negative if the first version is older, 0 if they are equal, positive if newer.

    v1.0 equals 1.0.0, and 1.0.0-beta2 < 1.0.0-RC1 < 1.0.0 < 1.0.0-patch1. Raises ValueError for
    what Composer does not take for a version, and for a dev version such as dev-main or 1.0.x-dev:
    it is a branch at some commit, which no range can place.
    """
    return _version_compare(_normalize(first), _normalize(second))


def _normalize(version: str) -> str:
    """VersionParser::normalize, for the versions of installed packages and of OSV ranges."""
    text = version.strip()
    if text.lower().startswith("dev-") or text in ("master", "trunk", "default"):
        raise ValueError(f"A branch, not a release: {version!r}")
    # The build metadata after a plus, which says nothing about the order. Not a search for its end:
    # with many pluses that takes time quadratic in the length (SEC-06).
    release, _, build = text.partition("+")
    if build and not re.search(r"\s", build, re.ASCII):
        text = release
    if text.lower().endswith("dev"):
        raise ValueError(f"A dev version, not a release: {version!r}")
    if found := _CLASSICAL.fullmatch(text):
        numbers = found[1] + (found[2] or ".0") + (found[3] or ".0") + (found[4] or ".0")
        stability, number = found[5], found[6]
    elif found := _DATE.fullmatch(text):
        numbers = re.sub(r"\D", ".", found[1])
        stability, number = found[2], found[3]
    else:
        raise ValueError(f"Not a Composer version: {version!r}")
    if stability and stability.lower() != "stable":
        word = _STABILITIES.get(stability.lower(), stability.lower())
        numbers += f"-{word}{(number or '').lstrip('.-')}"
    return numbers


def _version_compare(first: str, second: str) -> int:
    """PHP's version_compare for two versions Composer normalized."""
    one, other = _canonical(first).split("."), _canonical(second).split(".")
    for part, other_part in zip(one, other, strict=False):
        if part[:1].isdigit() and other_part[:1].isdigit():
            result = _sign(int(part) - int(other_part))
        elif part[:1].isdigit():
            result = _sign(_order("#") - _order(other_part))
        elif other_part[:1].isdigit():
            result = _sign(_order(part) - _order("#"))
        else:
            result = _sign(_order(part) - _order(other_part))
        if result:
            return result
    if len(one) == len(other):
        return 0
    longer, sign = (one, 1) if len(one) > len(other) else (other, -1)
    rest = longer[min(len(one), len(other))]
    # More numbers make a newer version; a word after them compares as one does with a number.
    return sign if rest[:1].isdigit() else sign * _sign(_order(rest) - _order("#"))


def _canonical(version: str) -> str:
    """php_canonicalize_version: a dot between digits and other characters, and in place of
    every -, _, + or other character that is neither a letter nor a digit."""
    canonical = [version[0]]
    for previous, character in pairwise(version):
        if character in "-_+":
            if canonical[-1] != ".":
                canonical.append(".")
        elif "." not in (previous, character) and previous.isdigit() != character.isdigit():
            if canonical[-1] != ".":
                canonical.append(".")
            canonical.append(character)
        elif not (character.isascii() and character.isalnum()):
            if canonical[-1] != ".":
                canonical.append(".")
        else:
            canonical.append(character)
    return "".join(canonical)


def _order(word: str) -> int:
    return next((order for name, order in _WORDS if word.startswith(name)), -1)


def _sign(number: int) -> int:
    return (number > 0) - (number < 0)
