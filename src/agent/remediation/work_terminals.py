import asyncio
import logging
import time
from collections.abc import AsyncIterator, Callable
from uuid import UUID, uuid4

from agent.access import UnlockedKeys, WorkSession, WorkTerminal
from agent.remediation.open_terminal import OpenTerminal
from agent.remediation.remediation_error import RemediationError
from agent.remediation.terminal_end import TerminalEnd
from agent.remediation.terminal_log import TerminalLog
from agent.results import UnknownError, UnknownReason
from agent.servers import ServerStore, WorkAccount, WorkAccountStore

# A shell nobody types in for this long is closed. Locking the key closes it at once.
IDLE_SECONDS = 30 * 60
# How often it is looked at whether its user may still use it.
CHECK_SECONDS = 15
# How long the page may take to begin reading a shell it opened.
READ_WITHIN_SECONDS = 30
MOST_OPEN = 3

logger = logging.getLogger(__name__)


class WorkTerminals:
    """The shells administrators open on servers to type in themselves (REM-02).

    What an administrator types is their own decision, so nothing is approved line by line, unlike
    a command a model or a runbook proposes (REM-01). Only the administrators' API uses this: no
    tool of the model, scan or automatic job opens, types in or reads a shell. A shell belongs to
    who opened it, and ends with the page that shows it.
    """

    def __init__(
        self,
        log: TerminalLog,
        servers: ServerStore,
        accounts: WorkAccountStore,
        keys: UnlockedKeys,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.log = log
        self.servers = servers
        self.accounts = accounts
        self.keys = keys
        self.clock = clock
        self._open: dict[UUID, OpenTerminal] = {}
        self._opening = asyncio.Lock()
        self._unread: set[asyncio.Task[None]] = set()

    async def open(self, server: str, columns: int, rows: int, *, actor: int) -> UUID:
        """Open the work account's shell for `actor`, and return what names it.

        Raises UnknownError if the server cannot be reached, and RemediationError if it gives no
        terminal, the key is locked or the administrator has too many open.
        """
        found = await asyncio.to_thread(self.servers.get, server)
        account = await asyncio.to_thread(self.accounts.get, found.name)
        key = self.keys.get(found.name, actor=actor)
        if key is None:
            raise RemediationError(
                "Unlock the work account's key with its passphrase first", code="work_key_locked"
            )
        # One at a time, so that two at once cannot pass the limit together.
        async with self._opening:
            if sum(one.actor == actor for one in self._open.values()) >= MOST_OPEN:
                raise RemediationError(
                    f"At most {MOST_OPEN} shells can be open", code="terminal_too_many"
                )
            session = WorkSession(found, account, key)
            name = uuid4()
            recorded = False
            try:
                await session.connect()
                # Recorded before the shell starts: none is ever open without a record.
                recorded = await asyncio.to_thread(self.log.opened, name, account, actor=actor)
                if not recorded:
                    raise RemediationError(
                        "The work account cannot be used any more", code="terminal_gone"
                    )
                terminal = await self._terminal(session, columns, rows)
            except BaseException:
                await session.close()
                if recorded:
                    await self._record(name, account, TerminalEnd.ENDED, actor)
                raise
            one = OpenTerminal(name, actor, account, session, terminal, self.clock())
            self._open[name] = one
        waiting = asyncio.create_task(self._end_unread(one))
        self._unread.add(waiting)
        waiting.add_done_callback(self._unread.discard)
        return name

    async def output(
        self, terminal: UUID, *, actor: int, signed_in: Callable[[], bool] = lambda: True
    ) -> AsyncIterator[str | TerminalEnd]:
        """What the shell prints as it does, and last why it is over.

        The shell ends when this is no longer read, or when `signed_in` says that whoever reads it
        is not signed in as an administrator any more. Raises RemediationError if it is not open,
        is somebody else's or is read already.
        """
        one = self._get(terminal, actor)
        if one.read:
            raise _gone()
        one.read = True
        try:
            async for text in self._read(one, signed_in):
                yield text
            yield one.end or TerminalEnd.ENDED
        finally:
            # Left behind if nothing else ended it: the page is gone. Shielded, as whoever read
            # it was cancelled.
            await asyncio.shield(self._end(one, TerminalEnd.LEFT))

    def write(self, terminal: UUID, text: str, *, actor: int) -> None:
        """Type in the shell. Raises RemediationError if it is not open or somebody else's."""
        one = self._get(terminal, actor)
        one.typed_at = self.clock()
        one.terminal.write(text)

    def resize(self, terminal: UUID, columns: int, rows: int, *, actor: int) -> None:
        self._get(terminal, actor).terminal.resize(columns, rows)

    async def close(self, terminal: UUID, *, actor: int) -> None:
        """End the shell. Does nothing if it is over or somebody else's."""
        one = self._open.get(terminal)
        if one is not None and one.actor == actor:
            await self._end(one, TerminalEnd.CLOSED)

    async def close_all(self, server: str, *, actor: int) -> None:
        """End the administrator's shells on a server, as when they lock its key."""
        for one in list(self._open.values()):
            if (one.account.server, one.actor) == (server, actor):
                await self._end(one, TerminalEnd.CLOSED)

    @staticmethod
    async def _terminal(session: WorkSession, columns: int, rows: int) -> WorkTerminal:
        try:
            return await session.open_terminal(columns, rows)
        except UnknownError as error:
            if error.unknown.reason is not UnknownReason.PERMISSION_DENIED:
                raise
            raise RemediationError(
                "The server gives the work account no terminal: its authorized_keys line has to"
                " begin with restrict,pty",
                code="terminal_refused",
            ) from None

    async def _read(self, one: OpenTerminal, signed_in: Callable[[], bool]) -> AsyncIterator[str]:
        """Read until the shell ends or something ends it, looking at its user meanwhile."""
        ending = asyncio.create_task(one.ending.wait())
        reading = asyncio.create_task(one.terminal.read())
        # Beside the reading: a busy database holds up no output.
        checking = asyncio.create_task(self._refused(one, signed_in))
        try:
            while True:
                await asyncio.wait({ending, reading, checking}, return_when=asyncio.FIRST_COMPLETED)
                if one.ending.is_set():
                    return
                if checking.done():
                    await self._end(one, checking.result())
                    return
                if reading.done():
                    text = reading.result()
                    if text is None:
                        await self._end(one, TerminalEnd.ENDED)
                        return
                    yield text
                    reading = asyncio.create_task(one.terminal.read())
        finally:
            ending.cancel()
            reading.cancel()
            checking.cancel()

    async def _refused(self, one: OpenTerminal, signed_in: Callable[[], bool]) -> TerminalEnd:
        """Look every CHECK_SECONDS, and return once the shell has to end, with why.

        One look may fail, as when the database is busy for a moment. A second in a row ends the
        shell: nobody could tell any more whether its user may still use it.
        """
        failed = False
        while True:
            await asyncio.sleep(CHECK_SECONDS)
            try:
                end = await self._checked(one, signed_in)
            except Exception as error:  # noqa: BLE001 - whatever it is, it could not be told
                logger.warning("Could not look at a shell's user: %s", type(error).__name__)
                if failed:
                    return TerminalEnd.REFUSED
                failed = True
            else:
                if end is not None:
                    return end
                failed = False

    async def _checked(
        self, one: OpenTerminal, signed_in: Callable[[], bool]
    ) -> TerminalEnd | None:
        if self.clock() - one.typed_at >= IDLE_SECONDS:
            return TerminalEnd.IDLE
        if not await asyncio.to_thread(signed_in):
            return TerminalEnd.REFUSED
        if not await asyncio.to_thread(self.log.allowed, one.account, actor=one.actor):
            return TerminalEnd.REFUSED
        return None

    async def _end_unread(self, one: OpenTerminal) -> None:
        await asyncio.sleep(READ_WITHIN_SECONDS)
        if not one.read:
            await self._end(one, TerminalEnd.LEFT)

    async def _end(self, one: OpenTerminal, end: TerminalEnd) -> None:
        """Close the connection and record it, once: the first reason is kept."""
        if self._open.pop(one.id, None) is None:
            return
        one.end = end
        one.ending.set()
        await one.session.close()
        await self._record(one.id, one.account, end, one.actor)

    async def _record(self, name: UUID, account: WorkAccount, end: TerminalEnd, actor: int) -> None:
        try:
            await asyncio.to_thread(self.log.ended, name, account, end, actor=actor)
        except Exception as error:  # noqa: BLE001 - the shell is closed all the same
            logger.warning("The end of a shell was not recorded: %s", type(error).__name__)

    def _get(self, terminal: UUID, actor: int) -> OpenTerminal:
        one = self._open.get(terminal)
        if one is None or one.actor != actor:
            raise _gone()
        return one


def _gone() -> RemediationError:
    return RemediationError("The shell is not open any more", code="terminal_gone")
