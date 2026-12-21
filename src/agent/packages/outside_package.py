from dataclasses import dataclass

from agent.packages.package import LONGEST_NAME
from agent.results import is_plain


@dataclass(frozen=True)
class OutsidePackage:
    """A package that came from another repository than the distribution's (CHK-07, #108).

    OSV does not cover it, so it is matched against NVD when the reviewed table maps it. `manager`
    is the collector's name, such as dpkg or rpm. `name` and `version` are the binary package's,
    as the package manager gives them. `origin` is the repository's origin (dpkg) or the vendor
    (rpm), shortened as reports show it. The server writes all of them, so none is trusted.
    """

    manager: str
    name: str
    version: str
    origin: str

    @property
    def plain(self) -> bool:
        """Whether its text can be kept, compared and shown (SEC-06), as for Package."""
        return all(is_plain(text, LONGEST_NAME) for text in (self.name, self.version, self.origin))
