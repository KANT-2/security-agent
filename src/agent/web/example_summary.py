from typing import Any

from pydantic import BaseModel


class ExampleSummary(BaseModel):
    """An example a check was verified on (AGT-04). It is made up, never from a server."""

    expected: str
    facts: dict[str, Any]
    packages: list[str]
    # Facts whose values are permission bits, for the screen to show in octal (2026-12-19).
    octal: list[str] = []
