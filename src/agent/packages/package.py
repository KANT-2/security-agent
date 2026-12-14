from dataclasses import dataclass


@dataclass(frozen=True)
class Package:
    """`ecosystem` is the full OSV name, e.g. Debian:12. `name` is the name used in OSV."""

    ecosystem: str
    name: str
    version: str
    location: str | None = None
