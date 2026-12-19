import shlex
from dataclasses import dataclass


@dataclass(frozen=True)
class ReadCommand:
    """A command that only reads. Arguments are kept apart so values are never parsed as code."""

    arguments: tuple[str, ...]
    timeout_seconds: float
    # What it runs as root, as its sudo rule names it: the program's absolute path and every
    # argument (SRV-05). Empty for a command the scan account runs as itself.
    sudo: tuple[str, ...] = ()

    def __str__(self) -> str:
        return shlex.join(self.arguments)
