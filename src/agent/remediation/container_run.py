from dataclasses import dataclass


@dataclass(frozen=True)
class ContainerRun:
    """How a command in a test container ended: its exit code and what it wrote."""

    exit_code: int
    stdout: str
    stderr: str = ""
