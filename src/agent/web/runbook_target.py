from pydantic import BaseModel


class RunbookTarget(BaseModel):
    """An unresolved vulnerability of a server, to open its runbook (REM-01)."""

    advisory_id: str
    packages: list[str]
    malicious: bool
    fixable: bool
    suppressed: bool
