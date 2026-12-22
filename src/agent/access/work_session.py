import shlex
from collections.abc import Sequence
from dataclasses import replace

import asyncssh

from agent.access.ssh_session import SshSession
from agent.access.work_output import WorkOutput
from agent.servers import Server, WorkAccount

# A connection that stopped answering is noticed within two minutes: a command has no time limit.
KEEPALIVE_SECONDS = 30
KEEPALIVE_MISSES = 3


class WorkSession(SshSession):
    """A connection to a server as its work account, to run one approved command (REM-01).

    It checks the server as every connection does (SRV-02), and logs in with the key an
    administrator unlocked. Only WorkRunner opens one: scans and the model never do (SEC-01).
    """

    def __init__(self, server: Server, account: WorkAccount, key: asyncssh.SSHKey) -> None:
        super().__init__(replace(server, user=account.user))
        self._key = key

    async def connect(self) -> None:
        """Log in, running nothing. Raises UnknownError if it cannot."""
        connection = await self._connect()
        connection.set_keepalive(KEEPALIVE_SECONDS, KEEPALIVE_MISSES)

    async def run_approved(self, command: str, output: WorkOutput) -> int | None:
        """Run `command` in bash exactly as it is written, and return its exit code.

        None if the connection was lost or the server told no exit code: the command may have
        finished, or still run. It gets no input and no terminal, so one that asks a question
        ends rather than waits. Nothing stops it for taking long.
        """
        connection = await self._connect()
        try:
            channel, _ = await connection.create_session(
                lambda: output, f"bash -c {shlex.quote(command)}", encoding=None
            )
            channel.write_eof()
            await output.closed
        except (asyncssh.Error, OSError):
            return None
        return channel.get_returncode()

    def _client_keys(self) -> Sequence[asyncssh.SSHKeyPair]:
        return asyncssh.load_keypairs(self._key)
