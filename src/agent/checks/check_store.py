from pathlib import Path

from agent.checks.check import Check


class CheckStore:
    def __init__(self, path: Path) -> None:
        self.path = path

    def save(self, check: Check) -> None:
        """Save a check. Raises CheckError if the name belongs to a check by another author."""
        raise NotImplementedError

    def get(self, name: str) -> Check:
        """Raises CheckError if there is no such check."""
        raise NotImplementedError

    def schedule(self, name: str, server: str) -> None:
        """Run a check on a server in every scheduled scan."""
        raise NotImplementedError

    def scheduled(self) -> list[tuple[Check, str]]:
        """Return the scheduled checks with their server names."""
        raise NotImplementedError
