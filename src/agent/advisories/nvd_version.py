"""Versions as NVD compares them: the upstream version, without a package's own parts (#108)."""

import re

_UPSTREAM = re.compile(r"\d+(?:\.\d+)*")
_PARTS = re.compile(r"[.\-]")
# What a version before the release adds, such as ~rc1 or beta1. Codenames such as precise and the
# ~ce~3 of old docker-ce packages are not among them.
_PRE_RELEASE = re.compile(r"(?<![a-z])(?:alpha|beta|rc|pre|dev)(?![a-z])", re.IGNORECASE)


def upstream_version(version: str) -> str:
    """The upstream version of a deb or rpm version, such as 1.26.2 of 1:1.26.2-1~bookworm.

    The epoch and the packaging revision after the last `-` go, and so does what a repository
    appends to the upstream version, such as +maria~deb12. Raises ValueError if no version is
    left, and for a version before the release, such as 17~rc1: taken as 17, it would pass for
    one with the fixes of 17 (CHK-04).
    """
    without_epoch = version.split(":", 1)[1] if re.match(r"\d+:", version) else version
    upstream = without_epoch.rsplit("-", 1)[0]
    found = _UPSTREAM.match(upstream)
    if found is None or _PRE_RELEASE.search(upstream, found.end()):
        raise ValueError("not a released upstream version")
    return found[0]


def compare(left: str, right: str) -> int:
    """-1, 0 or 1 as `left` is lower than, equal to or higher than `right`.

    Versions are split at dots and hyphens. Numbers compare as numbers and other parts as text.
    A missing part counts as 0 against a number, so 16 equals 16.0. Raises ValueError for parts
    that cannot be compared: a number against text, such as 1.0.1 against 1.0.rc1.
    """
    ours, theirs = _PARTS.split(left), _PARTS.split(right)
    for index in range(max(len(ours), len(theirs))):
        a = ours[index] if index < len(ours) else "0"
        b = theirs[index] if index < len(theirs) else "0"
        if a.isdigit() != b.isdigit():
            raise ValueError("the versions cannot be compared")
        a_key = (int(a), "") if a.isdigit() else (0, a)
        b_key = (int(b), "") if b.isdigit() else (0, b)
        if a_key != b_key:
            return -1 if a_key < b_key else 1
    return 0
