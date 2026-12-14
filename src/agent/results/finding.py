from dataclasses import dataclass

from agent.results.fix_status import FixStatus


@dataclass(frozen=True)
class Finding:
    """One known vulnerability, or malicious package, on one server."""

    server: str
    advisory_id: str
    ecosystem: str
    package: str
    version: str
    fix: FixStatus
    fixed_version: str | None = None
    location: str | None = None
    malicious: bool = False
