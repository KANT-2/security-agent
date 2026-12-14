import shlex
from dataclasses import dataclass


@dataclass(frozen=True)
class ReadCommand:
    """A command that only reads. Arguments are kept apart so values are never parsed as code."""

    arguments: tuple[str, ...]
    timeout_seconds: float

    def __str__(self) -> str:
        return shlex.join(self.arguments)
