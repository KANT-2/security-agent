import hashlib
from dataclasses import dataclass


@dataclass(frozen=True)
class UpgradeTarget:
    """A package to upgrade to its fixed version, in an OSV ecosystem such as Debian:12 (#60).

    The same target is the same test on every server, so its result is kept and used again.

    With `others`, the names of a server's other packages, the test is whether the package manager
    can have them and the fixed version together (#209). `binaries` are then the server's packages
    that are built from `package`, which are what is upgraded.
    """

    ecosystem: str
    package: str
    version: str
    binaries: tuple[str, ...] = ()
    others: tuple[str, ...] = ()

    @property
    def alongside(self) -> str:
        """What tells the tests with different servers' packages apart, or empty without any."""
        if not self.others:
            return ""
        names = "\n".join((*self.binaries, "", *self.others))
        return hashlib.sha256(names.encode()).hexdigest()
