"""Version order of Python packages, as PEP 440 defines it."""

from packaging.version import InvalidVersion, Version


def compare_pypi(first: str, second: str) -> int:
    """Negative if the first version is older, 0 if they are equal, positive if newer.

    1.0.post1 is newer than 1.0, 1.0rc1 is older, and 1.0 equals 1.0.0. Raises ValueError for a
    version PEP 440 does not allow.
    """
    try:
        older, newer = Version(first), Version(second)
    except InvalidVersion as error:
        raise ValueError(f"Not a PEP 440 version: {error}") from None
    return (older > newer) - (older < newer)
