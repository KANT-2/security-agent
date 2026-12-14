from pathlib import Path

from agent.servers.server import Server


class ServerStore:
    def __init__(self, path: Path) -> None:
        self.path = path

    def add(self, server: Server) -> None:
        """Register a server. Raises ServerError if the name is already taken."""
        raise NotImplementedError

    def get(self, name: str) -> Server:
        """Return a registered server. Raises ServerError for any other name or address (SEC-02)."""
        raise NotImplementedError

    def all(self) -> list[Server]:
        """Return all registered servers, ordered by name."""
        raise NotImplementedError

    def remove(self, name: str) -> None:
        """Unregister a server. Raises ServerError if it is not registered."""
        raise NotImplementedError
