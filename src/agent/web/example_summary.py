from typing import Any

from pydantic import BaseModel


class ExampleSummary(BaseModel):
    """An example a check was verified on (AGT-04). It is made up, never from a server."""

    expected: str
    facts: dict[str, Any]
    packages: list[str]
