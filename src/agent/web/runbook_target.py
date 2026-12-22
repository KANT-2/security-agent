from pydantic import BaseModel

from agent.results import Severity


class RunbookTarget(BaseModel):
    """An unresolved vulnerability of a server, to open its runbook (REM-01).

    `records` are the ids results name it by, such as Debian's own of a CVE.
    """

    advisory_id: str
    records: list[str]
    packages: list[str]
    malicious: bool
    fixable: bool
    suppressed: bool
    # None if the vulnerability data does not rate it.
    severity: Severity | None
