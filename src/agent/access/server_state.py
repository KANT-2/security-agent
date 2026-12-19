import re
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Self

from agent.access.commands import server_state
from agent.access.ssh_session import SshSession
from agent.results import UnknownError, UnknownReason

# The kernel's boot ID is a UUID. Anything else is not kept, so no other text reaches a snapshot.
BOOT_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")

SUBJECT = "server state"


@dataclass(frozen=True)
class ServerState:
    """What tells whether a server may have changed since a snapshot, by its own clock (CHK-06).

    `read_at` is the server's time when it was read, `boot_id` changes at every boot, and
    `packages_changed_at` is the latest change of a package database, or None if the server has
    none of those known. They are compared with later reads on the same server, never with the
    agent's clock.
    """

    read_at: datetime
    boot_id: str
    packages_changed_at: datetime | None = None

    @classmethod
    async def read(cls, session: SshSession) -> Self:
        """Read the state of the server. Raises UnknownError if it cannot be read."""
        result = await session.run(server_state())
        if result.exit_code != 0:
            raise UnknownError(
                SUBJECT,
                UnknownReason.COLLECTION_FAILED,
                f"the command ended with exit code {result.exit_code}",
            )
        return cls.parse(result.stdout)

    @classmethod
    def parse(cls, output: str) -> Self:
        """Read the output of commands.server_state. Raises UnknownError if it is not that."""
        values: dict[str, list[str]] = {}
        for line in output.splitlines():
            name, _, value = line.partition("\t")
            values.setdefault(name, []).append(value.strip())
        try:
            (now,) = values["now"]
            (boot,) = values["boot"]
            read_at = _time(now)
            changed = [_time(value) for value in values.get("packages", [])]
        except (KeyError, ValueError):
            raise _unreadable() from None
        if not BOOT_ID.fullmatch(boot):
            raise _unreadable()
        return cls(read_at, boot, max(changed, default=None))


def _time(seconds: str) -> datetime:
    """A time in whole seconds since the epoch. int() alone would also take signs and spaces."""
    if not seconds.isdigit():
        raise ValueError(seconds)
    return datetime.fromtimestamp(int(seconds), UTC)


def _unreadable() -> UnknownError:
    # The output is not repeated: it is text from the server.
    return UnknownError(SUBJECT, UnknownReason.COLLECTION_FAILED, "the output could not be read")
