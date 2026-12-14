from dataclasses import dataclass


@dataclass(frozen=True)
class RootRequest:
    """What the user is asked to allow. Built from what will actually run, never by the model."""

    server: str
    check: str
    path: str
