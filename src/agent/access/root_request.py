from dataclasses import dataclass


@dataclass(frozen=True)
class RootRequest:
    """What the user is asked to allow: one fact of the catalog, read as root (SRV-05).

    Built from the catalog entry that will actually be read, never by the model.
    """

    server: str
    fact: str
    path: str
