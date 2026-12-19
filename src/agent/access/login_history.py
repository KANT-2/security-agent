from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime
from typing import Self

from agent.access.commands import login_sessions
from agent.access.ssh_session import SshSession
from agent.results import UnknownError, UnknownReason

SUBJECT = "login records"


@dataclass(frozen=True)
class LoginHistory:
    """When login sessions on a server began and ended, by its clock (CHK-06).

    It holds no user names or addresses: they never leave the server. Each session is its start
    and its end, which is None while it is still open. A session whose end was not recorded ends
    when it began: such sessions end with a crash or a shutdown, which a changed boot ID tells.
    The agent's own commands open no session here, as its key gets no terminal (SRV-03).
    """

    sessions: tuple[tuple[datetime, datetime | None], ...] = ()

    @classmethod
    async def read(cls, session: SshSession) -> Self:
        """Read the login records. Raises UnknownError if they cannot be read."""
        result = await session.run(login_sessions())
        if result.exit_code != 0:
            raise UnknownError(SUBJECT, UnknownReason.COLLECTION_FAILED, "they could not be read")
        return cls.parse(result.stdout.splitlines())

    @classmethod
    def parse(cls, lines: Iterable[str]) -> Self:
        """Read the output of commands.login_sessions. Raises UnknownError if it is not that."""
        sessions = []
        for line in lines:
            if not line.strip():
                continue
            start, _, end = line.partition("\t")
            try:
                began = _time(start)
                ended = None if end == "open" else began if end == "-" else _time(end)
            except ValueError:
                # The line is not repeated: it is text from the server.
                raise UnknownError(
                    SUBJECT, UnknownReason.COLLECTION_FAILED, "the output could not be read"
                ) from None
            sessions.append((began, ended))
        return cls(tuple(sessions))

    def active_since(self, moment: datetime) -> bool:
        """Whether any session was open at `moment` or later: still open, or ended after it."""
        return any(end is None or end >= moment for _, end in self.sessions)


def _time(text: str) -> datetime:
    """An ISO 8601 time with its offset. One without an offset could be in any time zone."""
    time = datetime.fromisoformat(text)
    if time.tzinfo is None:
        raise ValueError(text)
    return time
