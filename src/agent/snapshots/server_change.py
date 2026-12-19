from dataclasses import dataclass

from agent.snapshots.server_change_kind import ServerChangeKind


@dataclass(frozen=True)
class ServerChange:
    """A sign that a server may have changed since its snapshot (CHK-06).

    `detail` says what could not be read for NOT_CONFIRMED. It never holds a user, an address or
    a line of a log: those never leave the server.
    """

    kind: ServerChangeKind
    detail: str = ""

    def __str__(self) -> str:
        return f"{self.kind} ({self.detail})" if self.detail else str(self.kind)
