from enum import StrEnum


class LoginOutcome(StrEnum):
    """How an attempt to sign in or set up ended, as login_attempts keeps it (WEB-01)."""

    SIGNED_IN = "signed in"
    SET_UP = "set up"
    WRONG = "wrong"
    LOCKED = "locked"
    PENDING = "pending"
    DISABLED = "disabled"
