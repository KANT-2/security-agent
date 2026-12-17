"""Ordering kernel releases as uname -r gives them, such as 6.1.0-18-amd64 (#59)."""

import re


def kernel_key(release: str) -> tuple[tuple[int, int | str], ...]:
    """A sort key: numbers compare as numbers, other text as text, and never with each other."""
    return tuple(
        (0, int(part)) if part.isdigit() else (1, part)
        for part in re.split(r"(\d+)", release)
        if part
    )


def newer_kernels(running: str, installed: tuple[str, ...]) -> tuple[str, ...]:
    """The installed kernels newer than the running one, which a reboot would start."""
    return tuple(k for k in installed if kernel_key(k) > kernel_key(running))
