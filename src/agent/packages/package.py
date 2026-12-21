from dataclasses import dataclass

from agent.results import is_plain

# The most bytes of a name, of a version and of the place a package was found in. No package
# manager takes longer names or versions. The three are part of one database index, which takes
# about 2,700 bytes for a row.
LONGEST_NAME = 256
LONGEST_PLACE = 1_500


@dataclass(frozen=True)
class Package:
    """`ecosystem` is the full OSV name, e.g. Debian:12. `name` is the name used in OSV."""

    ecosystem: str
    name: str
    version: str
    location: str | None = None

    @property
    def plain(self) -> bool:
        """Whether its text can be kept, compared and shown (SEC-06).

        It comes from the server, so it may be anything. A snapshot keeps only plain packages, and
        counts the others as unknown (Collector).
        """
        return (
            is_plain(self.name, LONGEST_NAME)
            and is_plain(self.version, LONGEST_NAME)
            and is_plain(self.location or "", LONGEST_PLACE)
        )
