from pathlib import Path

from agent.snapshots.snapshot import Snapshot


class SnapshotStore:
    """Collected snapshots (CHK-06). How long they are kept is undecided."""

    def __init__(self, path: Path) -> None:
        self.path = path

    def save(self, snapshot: Snapshot) -> None:
        """Keep a snapshot. Earlier snapshots of the server are kept too."""
        raise NotImplementedError

    def latest(self, server: str) -> Snapshot | None:
        """Return the newest snapshot of a server, or None if it was never collected."""
        raise NotImplementedError
