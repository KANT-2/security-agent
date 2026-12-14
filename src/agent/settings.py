"""Settings read from environment variables."""

import os
from pathlib import Path


def first_missing(*names: str) -> str | None:
    """Name of the first unset or empty environment variable, or None if all are set."""
    return next((name for name in names if not os.getenv(name)), None)


def data_dir() -> Path:
    """The directory for everything the agent stores. Created if it does not exist."""
    path = Path(os.getenv("VULN_AGENT_DATA_DIR", ""))
    # Timers start commands elsewhere, where a relative path would point to different data.
    if not path.is_absolute():
        raise ValueError("Set VULN_AGENT_DATA_DIR to the absolute path of a directory")
    try:
        # It holds vulnerability data, so other accounts must not be able to read it.
        path.mkdir(mode=0o700, parents=True, exist_ok=True)
    except OSError as error:
        raise ValueError(f"Could not create VULN_AGENT_DATA_DIR: {error.strerror}") from error
    return path
