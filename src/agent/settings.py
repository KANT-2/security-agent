"""Settings read from environment variables."""

import os
from pathlib import Path


def first_missing(*names: str) -> str | None:
    """Name of the first unset or empty environment variable, or None if all are set."""
    return next((name for name in names if not os.getenv(name)), None)


def data_dir() -> Path:
    """The directory for everything the agent stores. Must already exist."""
    path = Path(os.getenv("VULN_AGENT_DATA_DIR", ""))
    # Timers start commands elsewhere, where a relative path would point to different data.
    if not path.is_absolute() or not path.is_dir():
        raise ValueError("Set VULN_AGENT_DATA_DIR to the absolute path of an existing directory")
    return path
