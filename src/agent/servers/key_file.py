from pathlib import Path


def check_key_file(path: Path) -> None:
    """Raise ServerError unless the private key exists and only its owner can read it (SRV-01)."""
    raise NotImplementedError
