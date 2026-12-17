"""Ordering kernel releases as uname -r gives them, such as 6.1.0-18-amd64 (#59)."""

import re


def kernel_key(release: str) -> tuple[tuple[int, int | str], ...]:
    """A sort key, compared as rpmvercmp does: separators are ignored, numbers compare as numbers
    and words as words, and a number is newer than a word.

    So 4.18.0-305.3.1.el8_4.x86_64 is newer than 4.18.0-305.el8.x86_64.
    """
    return tuple(
        (1, int(part)) if part.isdigit() else (0, part)
        for part in re.findall(r"\d+|[a-z]+", release.lower())
    )


def kernel_flavor(release: str) -> tuple[str, ...]:
    """The kind of a kernel: the words of its release, without the numbers.

    6.1.0-18-amd64 is (amd,) and 6.1.0-18-rt-amd64 is (rt, amd); 5.14.0-427.13.1.el9_4.x86_64 is
    (el, x), as is 5.14.0-427.20.1.el9_4.x86_64.
    """
    return tuple(re.findall(r"[a-z]+", release.lower()))


def newer_kernels(running: str, installed: tuple[str, ...]) -> tuple[str, ...]:
    """The installed kernels of the running one's kind that are newer, which a reboot would start.

    A kernel of another kind, such as a real-time one beside the generic one that runs, is not
    started by a reboot unless someone chooses it.
    """
    flavor = kernel_flavor(running)
    return tuple(
        k for k in installed if kernel_flavor(k) == flavor and kernel_key(k) > kernel_key(running)
    )
