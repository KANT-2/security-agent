from pydantic import BaseModel

from agent.results import Severity
from agent.scan import SuppressionTarget


class OpenResultSummary(BaseModel):
    """A result scheduled scans found that is still there, and could be suppressed (AGT-04)."""

    kind: SuppressionTarget
    # The id of a vulnerability, or the name of a check.
    target: str
    malicious: bool
    # The packages a vulnerability was found in. Empty for a check.
    packages: list[str]
    # The servers it was found on and is not suppressed on.
    servers: list[str]
    # How the data rates a vulnerability: the highest on the servers it can be lowered on. None for
    # a check, a malicious package and what is not rated.
    severity: Severity | None
    # The servers its severity can be lowered on: rated above low there, and not lowered yet.
    lowerable: list[str]
