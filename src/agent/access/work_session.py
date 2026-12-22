import asyncio
import shlex
from collections.abc import Sequence
from dataclasses import replace

import asyncssh

from agent.access.ssh_session import CONNECT_TIMEOUT_SECONDS, SshSession
from agent.access.work_output import WorkOutput
from agent.access.work_terminal import WorkTerminal
from agent.results import UnknownReason
from agent.servers import Server, WorkAccount

# The administrator's shell. An account made without a shell of its own gets sh, which completes no
# names on Debian and Ubuntu: Tab only types a tab there. It gets bash if the server has it, and
# any other shell stays as the account has it. Every login shell can run this line.
LOGIN_SHELL = (
    "exec /bin/sh -c '"
    'case "${SHELL##*/}" in sh|dash|ash|"") command -v bash >/dev/null 2>&1 && exec bash -l;; esac;'
    ' exec "${SHELL:-/bin/sh}" -l\''
)

# A connection that stopped answering is noticed within two minutes: a command has no time limit.
KEEPALIVE_SECONDS = 30
KEEPALIVE_MISSES = 3


class WorkSession(SshSession):
    """A connection to a server as its work account: for one approved command (REM-01), or for
    the shell an administrator types in (REM-02).

    It checks the server as every connection does (SRV-02), and logs in with the key an
    administrator unlocked. Only WorkRunner and WorkTerminals open one: scans and the model never
    do (SEC-01).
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

    async def open_terminal(self, columns: int, rows: int) -> WorkTerminal:
        """Start the account's shell in a terminal of this size, or bash for sh (REM-02).

        Raises UnknownError if the server gives none, as when authorized_keys allows no terminal.
        """
        connection = await self._connect()
        try:
            async with asyncio.timeout(CONNECT_TIMEOUT_SECONDS):
                process = await connection.create_process(
                    LOGIN_SHELL,
                    term_type="xterm-256color",
                    term_size=(columns, rows),
                    encoding=None,
                )
        except TimeoutError:
            raise self._unknown(
                UnknownReason.TIMED_OUT, "the server did not start a shell in time"
            ) from None
        except (asyncssh.Error, OSError):
            raise self._unknown(
                UnknownReason.PERMISSION_DENIED, "the server gave the work account no terminal"
            ) from None
        return WorkTerminal(process)

    def _client_keys(self) -> Sequence[asyncssh.SSHKeyPair]:
        return asyncssh.load_keypairs(self._key)
