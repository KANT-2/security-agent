from dataclasses import dataclass


@dataclass(frozen=True)
class UpgradeTarget:
    """A package to upgrade to its fixed version, in an OSV ecosystem such as Debian:12 (#60).

    The same target is the same test on every server, so its result is kept and used again.
    """

    ecosystem: str
    package: str
    version: str
