from dataclasses import dataclass
from typing import Self


@dataclass(frozen=True)
class HostKey:
    public_key: str

    @classmethod
    async def fetch(cls, address: str, port: int) -> Self:
        """Ask a server for its host key without logging in."""
        raise NotImplementedError

    @property
    def fingerprint(self) -> str:
        """The SHA256 fingerprint as printed by ssh-keygen, for the administrator to compare."""
        raise NotImplementedError
