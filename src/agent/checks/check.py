from dataclasses import dataclass

from agent.checks.author import Author


@dataclass(frozen=True)
class Check:
    """One version of a check. `version` is 0 until CheckStore.save gives it a number."""

    name: str
    source: str
    author: Author
    version: int = 0
