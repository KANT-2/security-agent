from dataclasses import dataclass


@dataclass(frozen=True)
class ServiceState:
    """A service related to a package, as the server's snapshot saw it (#59)."""

    name: str
    running: bool
