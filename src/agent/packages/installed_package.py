from dataclasses import dataclass

from agent.packages.package import LONGEST_NAME
from agent.results import is_plain


@dataclass(frozen=True)
class InstalledPackage:
    """A binary package as the server's package manager names it (#209).

    `source` is the name its vulnerabilities are listed under: the source package's on Debian,
    SUSE and Alpine, and its own on Red Hat. No verdict is made from these. They only let a test
    container solve an upgrade together with what the server has. The server writes them, so none
    is trusted.
    """

    source: str
    name: str
    version: str

    @property
    def plain(self) -> bool:
        """Whether its text can be kept, compared and shown (SEC-06), as for Package."""
        return all(is_plain(text, LONGEST_NAME) for text in (self.source, self.name, self.version))
