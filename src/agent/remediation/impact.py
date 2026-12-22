from dataclasses import dataclass

from agent.remediation.server_impact import ServerImpact
from agent.results import FixStatus, Severity, Unknown, highest_severity


@dataclass(frozen=True)
class Impact:
    """Every server one vulnerability or malicious package affects (#59). Made by code alone.

    `advisory_id` is the CVE the records name when each names that one alone, so Debian's
    DEBIAN-CVE-2024-6387 and Ubuntu's UBUNTU-CVE-2024-6387 are one vulnerability. A record that
    names several CVEs, such as a DSA or a USN, or none, stays apart under its own id. `records`
    are the OSV records found, and each server says which one it was found by.

    `not_known` names the other registered servers it may affect as well, with the reason nothing
    can be said of them (CHK-04).
    """

    advisory_id: str
    servers: tuple[ServerImpact, ...]
    malicious: bool = False
    records: tuple[str, ...] = ()
    not_known: tuple[Unknown, ...] = ()

    @property
    def fixable(self) -> bool:
        """Whether a fixed version is available on at least one server."""
        return any(s.fix is FixStatus.AVAILABLE for s in self.servers)

    @property
    def severity(self) -> Severity | None:
        """The highest it has on any of the servers, or None if it is not rated (#39)."""
        return highest_severity(server.severity for server in self.servers)

    @property
    def server_count(self) -> int:
        """How many servers it affects. A server may have several findings of it, such as a
        kernel's packages or a library installed in several places."""
        return len({s.server for s in self.servers})
