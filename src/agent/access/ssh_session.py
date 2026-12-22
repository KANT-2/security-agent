import asyncio
import socket
from collections.abc import Sequence
from typing import Self

import asyncssh

from agent.access.command_output import CommandOutput
from agent.access.command_result import CommandResult
from agent.access.read_command import ReadCommand
from agent.access.registered_host_key import RegisteredHostKey
from agent.results import UnknownError, UnknownReason
from agent.servers import Server

# The longest a connection may take, from opening it to logging in (SEC-03).
CONNECT_TIMEOUT_SECONDS = 10.0

# How long a server may take to end a connection before it is dropped.
CLOSE_TIMEOUT_SECONDS = 5.0

# Host key algorithms, in the order OpenSSH prefers them. SHA-1 signatures (ssh-rsa) are left out.
HOST_KEY_ALGORITHMS = (
    "ssh-ed25519",
    "ecdsa-sha2-nistp521",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp256",
    "rsa-sha2-512",
    "rsa-sha2-256",
)


class SshSession:
    """A connection to one server. Connects when the first command runs."""

    def __init__(self, server: Server) -> None:
        self.server = server
        self._connection: asyncssh.SSHClientConnection | None = None
        self._connecting = asyncio.Lock()

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(self, *_: object) -> None:
        await self.close()

    async def run(self, command: ReadCommand) -> CommandResult:
        """Run a command within its time limit and the limit of what it may print.

        Accept only the stored host key, log in only with the registered key file, and never use
        passwords or ssh-agent (SRV-02). Raises UnknownError if the connection fails, the host key
        differs or a limit is reached.
        """
        connection = await self._connect()
        output = CommandOutput(command.most_output)
        try:
            async with asyncio.timeout(command.timeout_seconds):
                channel, _ = await connection.create_session(
                    lambda: output, str(command), encoding=None
                )
                await output.closed
        except TimeoutError:
            # Dropping the connection stops the command on the server too.
            await self._drop()
            raise self._unknown(
                UnknownReason.TIMED_OUT,
                f"the command did not finish within {command.timeout_seconds:g} seconds",
            ) from None
        except (asyncssh.Error, OSError):
            await self._drop()
            raise self._unknown(
                UnknownReason.CONNECTION_FAILED, "the connection was lost"
            ) from None
        if output.exceeded:
            # Dropping the connection stops the command on the server too.
            await self._drop()
            raise self._unknown(
                UnknownReason.COLLECTION_FAILED,
                f"the command printed more than {command.most_output // 1024**2} MiB",
            )
        exit_code = channel.get_returncode()
        return CommandResult(exit_code if exit_code is not None else -1, *output.taken())

    def key_fingerprint(self) -> str:
        """The SHA256 fingerprint of the registered key, as sshd writes it in its log.

        It tells the agent's own logins from others' (CHK-06). Raises UnknownError if the key
        file cannot be read; what it holds is never put in a message.
        """
        try:
            key = asyncssh.read_private_key(str(self.server.key_path))
        except (OSError, asyncssh.KeyImportError, ValueError):
            raise self._unknown(
                UnknownReason.CONNECTION_FAILED,
                "the registered key file cannot be read, is encrypted or holds no private key",
            ) from None
        return key.get_fingerprint("sha256")

    async def close(self) -> None:
        """Close the connection. Does nothing if no command has run. A server that does not answer
        holds up nobody: its connection is dropped."""
        connection, self._connection = self._connection, None
        if connection is not None:
            connection.close()
            try:
                async with asyncio.timeout(CLOSE_TIMEOUT_SECONDS):
                    await connection.wait_closed()
            except TimeoutError:
                connection.abort()

    async def _connect(self) -> asyncssh.SSHClientConnection:
        async with self._connecting:
            if self._connection is None:
                self._connection = await self._open()
            return self._connection

    async def _open(self) -> asyncssh.SSHClientConnection:
        server = self.server
        try:
            host_key = asyncssh.import_public_key(server.host_key)
        except (asyncssh.KeyImportError, ValueError):
            raise self._unknown(
                UnknownReason.CONNECTION_FAILED, "the stored host key cannot be read"
            ) from None
        client_keys = self._client_keys()
        if not client_keys:
            raise self._unknown(
                UnknownReason.CONNECTION_FAILED,
                "the registered key file cannot be read, is encrypted or holds no private key",
            )
        # The stored key's algorithms come first, so a server that still has it presents it. The
        # others follow, so a server whose key changed type presents another key, which is then
        # refused as a host key mismatch rather than failing the handshake unexplained.
        stored = [algorithm.decode() for algorithm in host_key.sig_algorithms]
        algorithms = stored + [a for a in HOST_KEY_ALGORITHMS if a not in stored]
        try:
            async with asyncio.timeout(CONNECT_TIMEOUT_SECONDS):
                return await asyncssh.connect(
                    server.address,
                    server.port,
                    username=server.user,
                    # Only the stored host key is trusted. No other key is known: these empty
                    # lists also keep asyncssh from reading ~/.ssh/known_hosts.
                    client_factory=lambda: RegisteredHostKey(host_key),
                    known_hosts=([], [], []),
                    server_host_key_algs=algorithms,
                    x509_trusted_certs=None,
                    client_keys=client_keys,
                    # Public key authentication only: no password, keyboard-interactive, GSSAPI
                    # or host-based login, and no keys from ssh-agent (SRV-02).
                    preferred_auth="publickey",
                    agent_path=None,
                    # The account's ~/.ssh/config could add keys, hosts or proxies.
                    config=None,
                )
        except asyncssh.HostKeyNotVerifiable:
            raise self._unknown(
                UnknownReason.HOST_KEY_MISMATCH,
                "the server presented a host key other than the registered one",
            ) from None
        except asyncssh.PermissionDenied:
            raise self._unknown(
                UnknownReason.CONNECTION_FAILED, "the server did not accept the registered key"
            ) from None
        except TimeoutError:
            raise self._unknown(
                UnknownReason.TIMED_OUT,
                f"no connection within {CONNECT_TIMEOUT_SECONDS:g} seconds",
            ) from None
        except (asyncssh.Error, OSError) as error:
            raise self._unknown(
                UnknownReason.CONNECTION_FAILED, connection_problem(error)
            ) from None

    def _client_keys(self) -> Sequence[asyncssh.SSHKeyPair]:
        """The registered key, or nothing if it cannot be used.

        Loaded here rather than by connect, so a key that cannot be used is not mistaken for a
        server that cannot be reached. An encrypted key is refused: nobody is there to type its
        passphrase. What the file holds is never put in a message.
        """
        try:
            return asyncssh.load_keypairs(str(self.server.key_path))
        except (OSError, asyncssh.KeyImportError, ValueError):
            return []

    async def _drop(self) -> None:
        connection, self._connection = self._connection, None
        if connection is not None:
            connection.abort()
            await connection.wait_closed()

    def _unknown(self, reason: UnknownReason, detail: str) -> UnknownError:
        # The subject is the name: an Unknown must not hold the address (SEC-04).
        return UnknownError(self.server.name, reason, detail)


def connection_problem(error: Exception) -> str:
    """Why a connection could not be made, without the address or the server's own words.

    What a server sends when it disconnects is not shown: it is text from outside (SEC-06).
    """
    if isinstance(error, ConnectionRefusedError):
        return "the server refused the connection"
    if isinstance(error, socket.gaierror):
        return "the address could not be resolved"
    if isinstance(error, OSError):
        return "the server could not be reached"
    return "the SSH handshake failed"
