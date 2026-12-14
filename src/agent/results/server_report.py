from dataclasses import dataclass

from agent.results.check_result import CheckResult
from agent.results.finding import Finding
from agent.results.status import Status
from agent.results.unknown import Unknown


@dataclass(frozen=True)
class ServerReport:
    server: str
    findings: tuple[Finding, ...] = ()
    check_results: tuple[CheckResult, ...] = ()
    unknowns: tuple[Unknown, ...] = ()

    @property
    def status(self) -> Status:
        """VULNERABLE if anything is, else UNKNOWN if anything could not be checked, else OK."""
        raise NotImplementedError
