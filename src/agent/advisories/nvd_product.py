import re
from dataclasses import dataclass

from agent.packages import OutsidePackage


@dataclass(frozen=True)
class NvdProduct:
    """One row of the reviewed table that maps a package to NVD's products (#108).

    A package matches when its manager is `manager`, its name matches the `package` pattern
    whole, and it came from one of `origins`: repositories that ship the upstream version as it
    is, so NVD's version ranges hold for it. A repository that backports fixes to older versions
    would give false alarms, so it is not listed. `origins` is None for a program installed by hand,
    whose origin is its path: it is taken to be the upstream version its file states (#199). `cpes` are the vendor and product NVD names it
    by, spelled as in its CPEs.
    """

    manager: str
    package: str
    origins: frozenset[str] | None
    cpes: tuple[tuple[str, str], ...]

    def matches(self, package: OutsidePackage) -> bool:
        return (
            package.manager == self.manager
            and (self.origins is None or package.origin in self.origins)
            and re.fullmatch(self.package, package.name) is not None
        )
