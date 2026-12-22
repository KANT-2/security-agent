from enum import StrEnum


class HeldBack(StrEnum):
    """Why a runbook's command is only shown, and not offered to run from the page (REM-01)."""

    # It holds a word the administrator has to replace first.
    FILL_IN = "fill_in"
    # It belongs in the application's own folder or environment, which the agent does not know.
    PROJECT = "project"
    # Without a question it could take other packages along that nobody saw.
    REMOVAL = "removal"
