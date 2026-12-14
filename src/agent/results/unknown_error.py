from agent.results.unknown import Unknown
from agent.results.unknown_reason import UnknownReason


class UnknownError(Exception):
    """Raised when something cannot be checked. The scanner turns it into an Unknown."""

    def __init__(self, subject: str, reason: UnknownReason, detail: str = "") -> None:
        super().__init__(f"Could not check {subject}: {reason}")
        self.unknown = Unknown(subject, reason, detail)
