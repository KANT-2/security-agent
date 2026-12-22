from enum import StrEnum


class TerminalEnd(StrEnum):
    """Why an administrator's shell is over (REM-02)."""

    # The shell itself ended, as with `exit`, or the server or network cut it off.
    ENDED = "ended"
    # The administrator closed it, or locked the key.
    CLOSED = "closed"
    # The page that showed it went away.
    LEFT = "left"
    # Nothing was typed for a while.
    IDLE = "idle"
    # Its user may not use the server's work account any more.
    REFUSED = "refused"
