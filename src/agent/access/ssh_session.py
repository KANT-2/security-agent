from typing import Self

from agent.access.command_result import CommandResult
from agent.access.read_command import ReadCommand
from agent.servers import Server


class SshSession:
    """A connection to one server. Connects when the first command runs."""

    def __init__(self, server: Server) -> None:
        self.server = server

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(self, *_: object) -> None:
        await self.close()

    async def run(self, command: ReadCommand) -> CommandResult:
        """Run a command within its time limit.

        Accept only the stored host key, log in only with the registered key file, and never use
        passwords or ssh-agent (SRV-02). Raises UnknownError if the connection fails, the host key
        differs or the time limit is reached.
        """
        raise NotImplementedError

    async def close(self) -> None:
        """Close the connection. Does nothing if no command has run."""
        raise NotImplementedError
