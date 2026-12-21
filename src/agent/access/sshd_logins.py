import re
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime
from typing import Self

from agent.access.commands import sshd_logins
from agent.access.epoch_time import epoch_time
from agent.access.root_reader import RootReader
from agent.access.root_request import RootRequest
from agent.results import UnknownError, UnknownReason

# How the user's leave to read sshd's authentication records is asked and kept (SRV-05). They
# are no fact of the catalog: the command chooses the journal.
FACT = "sshd logins"
SOURCE = "sshd authentication log"

# A key's SHA256 fingerprint as OpenSSH writes it, or `password` for a login without a key.
KEY = re.compile(r"SHA256:[A-Za-z0-9+/]{43}|password")


@dataclass(frozen=True)
class SshdLogins:
    """When sshd accepted logins to a server, by its clock, and with which key (CHK-06).

    It holds no user names or addresses: they are left on the server. Unlike the
    login records, it also has logins that ran a command and left without a session. `since` is
    when the records begin: nothing is known of logins before it.
    """

    since: datetime
    logins: tuple[tuple[datetime, str], ...] = ()

    @staticmethod
    def request(server: str) -> RootRequest:
        """What the user decides on to let scheduled scans read them on `server` (SRV-05)."""
        return RootRequest(server, FACT, SOURCE)

    @classmethod
    async def read(cls, reader: RootReader, server: str) -> Self:
        """Read them as root through the server's sudo rule, with the user's leave (SRV-05).

        Raises UnknownError if the server has no sudo rule for it, the user has not allowed it, or
        the records cannot be read.
        """
        result = await reader.run(cls.request(server), sshd_logins())
        if result.exit_code != 0:
            raise UnknownError(FACT, UnknownReason.COLLECTION_FAILED, "they could not be read")
        return cls.parse(result.stdout.splitlines())

    @classmethod
    def parse(cls, lines: Iterable[str]) -> Self:
        """Read what commands.sshd_logins printed. Raises UnknownError if it is not that."""
        since = None
        logins = []
        for line in lines:
            if not line.strip():
                continue
            seconds, _, key = line.partition("\t")
            try:
                if since is None and seconds == "since":
                    since = epoch_time(key)
                elif since is not None and KEY.fullmatch(key):
                    logins.append((epoch_time(seconds), key))
                else:
                    raise ValueError("Not a line of the command")
            except ValueError:
                # The line is not repeated: it is text from the server.
                raise UnknownError(
                    FACT, UnknownReason.COLLECTION_FAILED, "the output could not be read"
                ) from None
        if since is None:
            raise UnknownError(FACT, UnknownReason.COLLECTION_FAILED, "the output was empty")
        return cls(since, tuple(logins))

    def by_others_since(self, moment: datetime, own_key: str) -> bool:
        """Whether anyone logged in at `moment` or later with a key other than `own_key`.

        Raises UnknownError if the records begin after `moment`, such as when the journal was
        trimmed: a login before they begin is not known (CHK-04).
        """
        if self.since > moment:
            raise UnknownError(
                FACT, UnknownReason.COLLECTION_FAILED, "the records begin after the snapshot"
            )
        return any(at >= moment and key != own_key for at, key in self.logins)
