from dataclasses import dataclass

from agent.remediation.server_impact import ServerImpact
from agent.results import FixStatus


@dataclass(frozen=True)
class Impact:
    """Every server one vulnerability or malicious package affects (#59). Made by code alone."""

    advisory_id: str
    servers: tuple[ServerImpact, ...]
    malicious: bool = False

    @property
    def fixable(self) -> bool:
        """Whether a fixed version is available on at least one server."""
        return any(s.fix is FixStatus.AVAILABLE for s in self.servers)
