import codecs

import asyncssh

# How much is read at once. The server waits while nobody reads, so output is never piled up.
READ_BYTES = 32 * 1024


class WorkTerminal:
    """The work account's own shell on a server, for an administrator to type in (REM-02)."""

    def __init__(self, process: asyncssh.SSHClientProcess[bytes]) -> None:
        self._process = process
        self._decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")

    async def read(self) -> str | None:
        """What the shell printed next, or None once it ended or the connection was lost."""
        while True:
            try:
                data = await self._process.stdout.read(READ_BYTES)
            except (asyncssh.Error, OSError):
                return None
            if not data:
                return None
            # A character may come in two pieces.
            if text := self._decoder.decode(data):
                return text

    def write(self, text: str) -> None:
        """Type `text`. Does nothing once the shell ended."""
        if not self._process.is_closing():
            self._process.stdin.write(text.encode(errors="replace"))

    def resize(self, columns: int, rows: int) -> None:
        if not self._process.is_closing():
            self._process.change_terminal_size(columns, rows)
