from dataclasses import dataclass
from typing import Self

from agent.access.ssh_session import SshSession


@dataclass(frozen=True)
class OperatingSystem:
    """`distro_id` and `release` are ID and VERSION_ID from /etc/os-release."""

    distro_id: str
    release: str
    label: str
    running_kernel: str

    @classmethod
    async def detect(cls, session: SshSession) -> Self:
        """Raises UnknownError if the system cannot be identified."""
        raise NotImplementedError
