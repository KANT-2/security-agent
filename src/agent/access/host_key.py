import asyncio
import base64
import hashlib
from dataclasses import dataclass
from typing import Self

import asyncssh

from agent.access.ssh_session import (
    CONNECT_TIMEOUT_SECONDS,
    HOST_KEY_ALGORITHMS,
    connection_problem,
)
from agent.results import UnknownError, UnknownReason

SUBJECT = "the host key"


@dataclass(frozen=True)
class HostKey:
    """`public_key` is in the form of authorized_keys and known_hosts: `ssh-ed25519 AAAA...`."""

    public_key: str

    @classmethod
    async def fetch(cls, address: str, port: int) -> Self:
        """Ask a server for its host key without logging in.

        Only the key exchange is done: no account, key or password is offered. Of the server's
        keys, the one of the first type in HOST_KEY_ALGORITHMS is returned. Raises
        UnknownError if the server cannot be reached in CONNECT_TIMEOUT_SECONDS (SEC-03).
        """
        try:
            async with asyncio.timeout(CONNECT_TIMEOUT_SECONDS):
                key = await asyncssh.get_server_host_key(
                    address, port, server_host_key_algs=HOST_KEY_ALGORITHMS, config=None
                )
        except TimeoutError:
            raise UnknownError(
                SUBJECT,
                UnknownReason.TIMED_OUT,
                f"no answer within {CONNECT_TIMEOUT_SECONDS:g} seconds",
            ) from None
        except (asyncssh.Error, OSError) as error:
            raise UnknownError(
                SUBJECT, UnknownReason.CONNECTION_FAILED, connection_problem(error)
            ) from None
        if key is None:
            raise UnknownError(
                SUBJECT, UnknownReason.CONNECTION_FAILED, "the server presented no host key"
            )
        algorithm, blob = key.export_public_key("openssh").decode().split()[:2]
        return cls(f"{algorithm} {blob}")

    @property
    def algorithm(self) -> str:
        """The key type, such as ssh-ed25519, which tells the file to compare on the server."""
        return self.public_key.split()[0]

    @property
    def server_file(self) -> str:
        """Where OpenSSH keeps this key on the server, for `ssh-keygen -lf` to print."""
        kind = (
            "ecdsa" if self.algorithm.startswith("ecdsa-") else self.algorithm.removeprefix("ssh-")
        )
        return f"/etc/ssh/ssh_host_{kind}_key.pub"

    @property
    def fingerprint(self) -> str:
        """The SHA256 fingerprint as printed by ssh-keygen, for the administrator to compare."""
        blob = base64.b64decode(self.public_key.split()[1])
        digest = base64.b64encode(hashlib.sha256(blob).digest()).decode()
        return f"SHA256:{digest.rstrip('=')}"
