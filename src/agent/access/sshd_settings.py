import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Self

from agent.access.commands import sshd_settings
from agent.access.root_reader import RootReader
from agent.access.root_request import RootRequest
from agent.results import UnknownError, UnknownReason

# How the user's leave to read sshd's settings is asked and kept (SRV-05). One decision covers
# every setting: they all come from one run of sshd -T, which is no file of the catalog.
FACT = "sshd settings"
SOURCE = "sshd -T"

# A line of sshd -T: a lowercase keyword, then a space and the value, if it has one.
LINE = re.compile(r"(?P<keyword>[a-z][a-z0-9]*)(?: (?P<value>.*))?")


@dataclass(frozen=True)
class SshdSettings:
    """The settings sshd uses on a server, as `sshd -T` prints them (CHK-01).

    Each keyword maps to its values in the order printed: most have one, and some, such as
    listenaddress, have one a line. They stay in the probe that reads them: only the values of
    catalog entries leave it (CHK-06).
    """

    values: Mapping[str, tuple[str, ...]]

    @staticmethod
    def request(server: str) -> RootRequest:
        """What the user decides on to let scans read them on `server` (SRV-05)."""
        return RootRequest(server, FACT, SOURCE)

    @classmethod
    async def read(cls, reader: RootReader, server: str) -> Self:
        """Read them as root through the server's sudo rule, with the user's leave (SRV-05).

        Raises UnknownError if the server has no sudo rule for it, if the user has not allowed it,
        or if sshd gives no settings. sshd's messages may quote its
        configuration, so none of them is kept.
        """
        result = await reader.run(cls.request(server), sshd_settings())
        if result.exit_code != 0:
            raise UnknownError(FACT, UnknownReason.COLLECTION_FAILED, "sshd gave no settings")
        return cls.parse(result.stdout.splitlines())

    @classmethod
    def parse(cls, lines: Iterable[str]) -> Self:
        """Read what sshd -T printed. Raises UnknownError if it is not that."""
        values: dict[str, list[str]] = {}
        for line in lines:
            if not line.strip():
                continue
            found = LINE.fullmatch(line)
            if found is None:
                raise UnknownError(FACT, UnknownReason.COLLECTION_FAILED, "not what sshd -T prints")
            values.setdefault(found["keyword"], []).append(found["value"] or "")
        if not values:
            raise UnknownError(FACT, UnknownReason.COLLECTION_FAILED, "sshd gave no settings")
        return cls({keyword: tuple(found) for keyword, found in values.items()})
