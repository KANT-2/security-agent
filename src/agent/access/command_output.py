import asyncio

import asyncssh


class CommandOutput(asyncssh.SSHClientSession[bytes]):
    """What one command prints, kept up to a limit (SEC-06).

    A server decides how much a command prints, and it could be endless. Past `limit` bytes, of
    stdout and stderr together, what was kept is dropped, `exceeded` is set, and nothing more is
    kept: whoever ran the command drops the connection. `closed` is done when the command ended or
    exceeded the limit, or raises what ended the connection.
    """

    def __init__(self, limit: int) -> None:
        self.stdout = bytearray()
        self.stderr = bytearray()
        self.exceeded = False
        self.closed: asyncio.Future[None] = asyncio.get_running_loop().create_future()
        self._left = limit

    def taken(self) -> tuple[str, str]:
        """stdout and stderr as text, dropping the bytes they were read from."""
        text = self.stdout.decode(errors="replace"), self.stderr.decode(errors="replace")
        self.stdout.clear()
        self.stderr.clear()
        return text

    def data_received(self, data: bytes, datatype: asyncssh.DataType) -> None:
        if self.exceeded:
            return
        self._left -= len(data)
        if self._left < 0:
            self.exceeded = True
            self.stdout.clear()
            self.stderr.clear()
            # At once: a server that lies may never confirm that the command is over.
            self.connection_lost(None)
            return
        kept = self.stderr if datatype == asyncssh.EXTENDED_DATA_STDERR else self.stdout
        kept += data

    def connection_lost(self, exc: Exception | None) -> None:
        if self.closed.done():
            return
        if exc is None:
            self.closed.set_result(None)
        else:
            self.closed.set_exception(exc)
