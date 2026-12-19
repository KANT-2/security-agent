import re
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Self

from agent.access.commands import sshd_logins
from agent.access.root_reader import RootReader
from agent.access.root_request import RootRequest
from agent.results import UnknownError, UnknownReason

# How the user's leave to read sshd's authentication records is asked and kept (SRV-05). They
# are no fact of the catalog: the helper chooses the log file or the journal.
FACT = "sshd logins"
SOURCE = "sshd authentication log"

# A key's SHA256 fingerprint as OpenSSH writes it, or `password` for a login without a key.
KEY = re.compile(r"SHA256:[A-Za-z0-9+/]{43}|password")


@dataclass(frozen=True)
class SshdLogins:
    """When sshd accepted logins to a server, by its clock, and with which key (CHK-06).

    It holds no user names or addresses: the read helper leaves them on the server. Unlike the
    login records, it also has logins that ran a command and left without a session.
    """

    logins: tuple[tuple[datetime, str], ...] = ()

    @classmethod
    async def read(cls, reader: RootReader, server: str) -> Self:
        """Read them through the read helper, with the user's leave (SRV-05).

        Raises UnknownError if the server has no helper, the user has not allowed it, or the
        records cannot be read.
        """
        result = await reader.run(RootRequest(server, FACT, SOURCE), sshd_logins())
        if result.exit_code != 0:
            raise UnknownError(FACT, UnknownReason.COLLECTION_FAILED, "they could not be read")
        return cls.parse(result.stdout.splitlines())

    @classmethod
    def parse(cls, lines: Iterable[str]) -> Self:
        """Read what the helper printed. Raises UnknownError if it is not that."""
        logins = []
        for line in lines:
            if not line.strip():
                continue
            seconds, _, key = line.partition("\t")
            if not seconds.isdigit() or not KEY.fullmatch(key):
                # The line is not repeated: it is text from the server.
                raise UnknownError(
                    FACT, UnknownReason.COLLECTION_FAILED, "the output could not be read"
                )
            logins.append((datetime.fromtimestamp(int(seconds), UTC), key))
        return cls(tuple(logins))

    def by_others_since(self, moment: datetime, own_key: str) -> bool:
        """Whether anyone logged in at `moment` or later with a key other than `own_key`."""
        return any(at >= moment and key != own_key for at, key in self.logins)
