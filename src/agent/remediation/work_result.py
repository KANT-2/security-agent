from dataclasses import dataclass


@dataclass(frozen=True)
class WorkResult:
    """What a command printed so far, for administrators only (REM-01, SEC-04).

    `cut` says that the beginning was dropped for being too long.
    """

    text: str
    cut: bool
