from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True, slots=True)
class NvdFeedFile:
    """A downloaded feed file to write, with the SHA-256 its .meta gave."""

    name: str
    sha256: str
    path: Path
