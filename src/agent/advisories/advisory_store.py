from collections.abc import AsyncIterator
from datetime import datetime
from pathlib import Path

from agent.advisories.advisory import Advisory


class AdvisoryStore:
    """Vulnerability data on disk. An interrupted write leaves the earlier data intact (VUL-01)."""

    def __init__(self, path: Path) -> None:
        self.path = path

    async def replace(
        self, ecosystem: str, advisories: AsyncIterator[Advisory], updated_at: datetime
    ) -> None:
        """Replace all data of an ecosystem."""
        raise NotImplementedError

    async def merge(
        self, ecosystem: str, advisories: AsyncIterator[Advisory], updated_at: datetime
    ) -> None:
        """Add or overwrite changed records and delete withdrawn ones."""
        raise NotImplementedError

    def updated_at(self, ecosystem: str) -> datetime | None:
        """When the ecosystem was last updated, or None if it was never downloaded."""
        raise NotImplementedError

    def find(self, ecosystem: str, package: str) -> list[Advisory]:
        raise NotImplementedError
