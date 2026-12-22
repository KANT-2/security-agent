import asyncio

import asyncssh

# What is kept of one command's output. A server decides how much it prints (SEC-06).
MOST_OUTPUT = 1024**2
# How long to wait for the rest of the output once the command itself has ended.
REST_SECONDS = 5.0


class WorkOutput(asyncssh.SSHClientSession[bytes]):
    """What an approved command prints, stdout and stderr as they arrive (REM-01).

    Past `limit` bytes the oldest is dropped and `cut` is set: errors come last, and the command
    is never stopped for printing much, as stopping an upgrade midway can break a server.
    `closed` is done when the command ended, or raises what ended the connection.
    """

    def __init__(self, limit: int = MOST_OUTPUT) -> None:
        self.limit = limit
        self.cut = False
        self.closed: asyncio.Future[None] = asyncio.get_running_loop().create_future()
        self._kept = bytearray()

    @property
    def text(self) -> str:
        return self._kept.decode(errors="replace")

    def data_received(self, data: bytes, datatype: asyncssh.DataType) -> None:
        self._kept += data
        if len(self._kept) > self.limit:
            self.cut = True
            del self._kept[: len(self._kept) - self.limit]

    def exit_status_received(self, status: int) -> None:
        # A program left running in the background holds the output open, for as long as it runs.
        asyncio.get_running_loop().call_later(REST_SECONDS, self.connection_lost, None)

    def connection_lost(self, exc: Exception | None) -> None:
        if self.closed.done():
            return
        if exc is None:
            self.closed.set_result(None)
        else:
            self.closed.set_exception(exc)
