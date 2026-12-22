from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class WorkAccount:
    """The account that runs approved commands on a server, apart from the scan account (REM-01)."""

    server: str
    user: str
    key_path: Path
