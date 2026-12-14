"""Settings read from environment variables."""

import os


def first_missing(*names: str) -> str | None:
    """Name of the first unset or empty environment variable, or None if all are set."""
    return next((name for name in names if not os.getenv(name)), None)
