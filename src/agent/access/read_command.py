import shlex
from dataclasses import dataclass

# The most a command may print, in bytes. The longest listings, of a server's packages and their
# repositories, take a few MiB.
MOST_OUTPUT = 16 * 1024 * 1024


@dataclass(frozen=True)
class ReadCommand:
    """A command that only reads. Arguments are kept apart so values are never parsed as code."""

    arguments: tuple[str, ...]
    timeout_seconds: float
    # What it runs as root, as its sudo rule names it: the program's absolute path and every
    # argument (SRV-05). Empty for a command the scan account runs as itself.
    sudo: tuple[str, ...] = ()
    # The most bytes it may print. Past it the command is stopped and nothing is kept (SEC-06).
    most_output: int = MOST_OUTPUT

    def __str__(self) -> str:
        return shlex.join(self.arguments)
