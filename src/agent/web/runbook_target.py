from pydantic import BaseModel

from agent.results import Exposure, Severity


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
    # Whether what it is in runs on the server, or None if that is not known.
    exposure: Exposure | None
