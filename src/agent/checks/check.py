from dataclasses import dataclass

from agent.checks.author import Author


@dataclass(frozen=True)
class Check:
    name: str
    source: str
    author: Author
