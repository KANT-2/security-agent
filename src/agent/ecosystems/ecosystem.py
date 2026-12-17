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

    def release(self, osv_name: str) -> str | None:
        """The name packages use for the data of an OSV ecosystem, or None to leave it out.

        Packages are matched against the data of their own name only (VUL-02).
        """
        return osv_name

    def needs_subscription(self, osv_name: str) -> bool:
        """Whether fixes in this OSV ecosystem need a paid subscription."""
        return False
