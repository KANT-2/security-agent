from abc import ABC, abstractmethod


class Ecosystem(ABC):
    """`name` is the OSV ecosystem without its release, e.g. Debian for Debian:12."""

    name: str

    @abstractmethod
    def compare(self, first: str, second: str) -> int:
        """Negative if the first version is older, 0 if they are equal, positive if newer."""

    @abstractmethod
    def normalize(self, package: str) -> str:
        """The package name as written in OSV."""
