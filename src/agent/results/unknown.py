from dataclasses import dataclass

from agent.results.unknown_reason import UnknownReason


@dataclass(frozen=True)
class Unknown:
    """Something that could not be checked. Must not contain addresses or file contents."""

    subject: str
    reason: UnknownReason
    detail: str = ""
