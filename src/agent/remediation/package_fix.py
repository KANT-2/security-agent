from dataclasses import dataclass

from agent.remediation.impact import Impact
from agent.remediation.server_impact import ServerImpact
from agent.results import FixStatus, Severity, exposure_rank, highest_severity


@dataclass(frozen=True)
class PackageFix:
    """One package to fix on one server, with all its open vulnerabilities there (REM-01).

    `found` are they and how each is on the server: one is there again for every record of it
    that found the package, such as a GHSA and a PYSEC, so counts go by the vulnerability.
    `first` is the one to open the runbook of: when there are fixes, the one with the newest, as
    upgrading to it takes the others too.
    """

    kernel: bool
    found: tuple[tuple[Impact, ServerImpact], ...]
    first: tuple[Impact, ServerImpact]

    @property
    def malicious(self) -> bool:
        return any(impact.malicious for impact, _ in self.found)

    @property
    def advisories(self) -> tuple[str, ...]:
        """The vulnerabilities by their ids, each once."""
        return tuple(dict.fromkeys(impact.advisory_id for impact, _ in self.found))

    @property
    def fixable(self) -> int:
        """How many of them have a fix to install."""
        return len({i.advisory_id for i, found in self.found if found.fix is FixStatus.AVAILABLE})

    @property
    def severity(self) -> Severity | None:
        return highest_severity(found.severity for _, found in self.found)

    @property
    def in_use(self) -> int:
        """0 when one of them is in something that runs, 1 when that is not known, or 2."""
        return min(exposure_rank(found.exposure) for _, found in self.found)
