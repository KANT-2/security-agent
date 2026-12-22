from pydantic import BaseModel


class RunbookCommandForm(BaseModel):
    """Which command of a runbook to prepare (REM-01).

    `text` only confirms what the page showed: the command kept is the one code made now, and a
    runbook that changed since is refused.
    """

    advisory_id: str
    position: int
    text: str
