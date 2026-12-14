from dataclasses import dataclass
from pathlib import Path

DEFAULT_LIBRARY_ROOTS = ("/opt", "/srv", "/var/www", "/home", "/usr/local", "/usr/lib")


@dataclass(frozen=True)
class Server:
    name: str
    address: str
    user: str
    key_path: Path
    host_key: str
    port: int = 22
    library_roots: tuple[str, ...] = DEFAULT_LIBRARY_ROOTS
