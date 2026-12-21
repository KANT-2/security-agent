from dataclasses import dataclass

from agent.results.plain_text import one_line
from agent.results.unknown_reason import UnknownReason

# The most characters of a subject, which is part of a database index, and of a detail, which may
# list the names of many packages.
MOST_SUBJECT = 300
MOST_DETAIL = 10_000


@dataclass(frozen=True)
class Unknown:
    """Something that could not be checked. Must not contain addresses or file contents.

    The subject and the detail may name something on a server, such as a directory. Each is kept as
    one printable line of a limited length, so it cannot pose as other lines of a report (SEC-06).
    """

    subject: str
    reason: UnknownReason
    detail: str = ""

    def __post_init__(self) -> None:
        object.__setattr__(self, "subject", one_line(self.subject, MOST_SUBJECT))
        object.__setattr__(self, "detail", one_line(self.detail, MOST_DETAIL))
