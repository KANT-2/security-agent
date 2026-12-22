import asyncio
import logging
import time
from collections.abc import Callable
from dataclasses import replace

from agent.access import UnlockedKeys, WorkOutput, WorkSession
from agent.remediation.remediation_error import RemediationError
from agent.remediation.work_command import WorkCommand
from agent.remediation.work_command_state import WorkCommandState
from agent.remediation.work_command_store import WorkCommandStore
from agent.remediation.work_result import WorkResult
from agent.servers import ServerStore, WorkAccountStore

# What a command printed is dropped an hour after it ended. It is never stored.
OUTPUT_SECONDS = 60 * 60
# The most characters of it an administrator can send to the model at once.
MOST_SENT = 20_000

logger = logging.getLogger(__name__)


class WorkRunner:
    """Runs the commands administrators approve, each once and exactly as written (REM-01).

    It is the only way a changing command reaches a server, and only the administrators' API
    calls it: no tool of the model, scan or automatic job does. Output stays in the memory of
    this process for administrators to read. One runner exists for each web process, and a
    command it is not running that never ended is unknown: the process that ran it is gone.
    """

    def __init__(
        self,
        commands: WorkCommandStore,
        servers: ServerStore,
        accounts: WorkAccountStore,
        keys: UnlockedKeys,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.commands = commands
        self.servers = servers
        self.accounts = accounts
        self.keys = keys
        self.clock = clock
        self._running: dict[int, asyncio.Task[None]] = {}
        self._outputs: dict[int, tuple[WorkOutput, float | None]] = {}
        self._sent: dict[int, str] = {}

    def get(self, command_id: int) -> WorkCommand:
        return self._seen(self.commands.get(command_id))

    def of_server(self, server: str) -> list[WorkCommand]:
        return [self._seen(command) for command in self.commands.of_server(server)]

    def output(self, command_id: int) -> WorkResult:
        """What the command printed so far. Raises RemediationError once it was dropped."""
        self._drop_old_outputs()
        found = self._outputs.get(command_id)
        if found is None:
            raise RemediationError(
                "What the command printed is not kept any more", code="command_output_gone"
            )
        return WorkResult(found[0].text, found[0].cut)

    def send(self, command_id: int, text: str) -> None:
        """Let the model read `text`: what an administrator chose of a command's output (SEC-04).

        They may have removed parts of it. Raises RemediationError if the command has not ended,
        its output was dropped, or the text is blank or longer than MOST_SENT.
        """
        ended = (WorkCommandState.FINISHED, WorkCommandState.UNKNOWN)
        if self.get(command_id).state not in ended:
            raise RemediationError("The command has not ended", code="command_not_ended")
        self.output(command_id)
        if not text.strip():
            raise RemediationError("There is nothing to send", code="command_output_blank")
        if len(text) > MOST_SENT:
            raise RemediationError(
                f"At most {MOST_SENT} characters can be sent", code="command_output_long"
            )
        self._sent[command_id] = text

    def sent(self, command_id: int) -> str | None:
        """What an administrator sent of a command's output. None if they sent nothing."""
        self._drop_old_outputs()
        return self._sent.get(command_id)

    async def run(self, command_id: int, *, actor: int) -> WorkCommand:
        """Start a command `actor` approved, and return while it runs.

        The server is logged in to first, so one that cannot be reached leaves the approval
        unspent and raises UnknownError. Raises RemediationError if the command cannot run or
        the administrator has not unlocked the work key.
        """
        command = await asyncio.to_thread(self.commands.get, command_id)
        if command.state is WorkCommandState.EXPIRED:
            raise RemediationError(
                "The command can no longer run: have it proposed again", code="command_expired"
            )
        if command.state is not WorkCommandState.WAITING:
            raise RemediationError("The command was decided on before", code="command_decided")
        server = await asyncio.to_thread(self.servers.get, command.server)
        account = await asyncio.to_thread(self.accounts.get, command.server)
        key = self.keys.get(command.server, actor=actor)
        if key is None:
            raise RemediationError(
                "Unlock the work account's key with its passphrase first", code="work_key_locked"
            )
        session = WorkSession(server, account, key)
        try:
            await session.connect()
            # Recorded first: whatever happens next, this approval can never run it again. It
            # also checks that the server and account are still those the command was for.
            await asyncio.to_thread(self.commands.start, command_id, actor=actor)
        except BaseException:
            await session.close()
            raise
        self._drop_old_outputs()
        output = WorkOutput()
        self._outputs[command_id] = output, None
        self._running[command_id] = asyncio.create_task(
            self._finish(session, command_id, command.command, output)
        )
        return await asyncio.to_thread(self.get, command_id)

    async def wait(self, command_id: int) -> None:
        """Wait until a command this process runs has ended."""
        task = self._running.get(command_id)
        if task is not None:
            await asyncio.shield(task)

    async def _finish(
        self, session: WorkSession, command_id: int, command: str, output: WorkOutput
    ) -> None:
        try:
            exit_code = await session.run_approved(command, output)
            await asyncio.to_thread(self.commands.end, command_id, exit_code)
        except Exception as error:  # noqa: BLE001 - whatever it is, the end is unknown
            # Without an end it is shown as unknown. The text may hold what the server said.
            logger.warning("The end of command %s was lost: %s", command_id, type(error).__name__)
        finally:
            self._outputs[command_id] = output, self.clock()
            self._running.pop(command_id, None)
            await session.close()

    def _seen(self, command: WorkCommand) -> WorkCommand:
        if command.state is WorkCommandState.RUNNING and command.id not in self._running:
            # It may have ended between reading the record and looking here.
            again = self.commands.get(command.id)
            if again.state is not WorkCommandState.RUNNING:
                return again
            return replace(again, state=WorkCommandState.UNKNOWN)
        return command

    def _drop_old_outputs(self) -> None:
        oldest = self.clock() - OUTPUT_SECONDS
        for command_id, (_, ended) in list(self._outputs.items()):
            if ended is not None and ended <= oldest:
                self._outputs.pop(command_id, None)
                self._sent.pop(command_id, None)
