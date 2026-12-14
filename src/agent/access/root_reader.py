from agent.access.command_result import CommandResult
from agent.access.read_command import ReadCommand
from agent.access.root_grant_store import RootGrantStore
from agent.access.root_request import RootRequest
from agent.access.ssh_session import SshSession


class RootReader:
    """Reads files as root through the helper on the server."""

    def __init__(self, session: SshSession, grants: RootGrantStore, *, scheduled: bool) -> None:
        self.session = session
        self.grants = grants
        self.scheduled = scheduled

    async def run(self, request: RootRequest, command: ReadCommand) -> CommandResult:
        """Run a command through the helper if the user has allowed it.

        Raises UnknownError with ROOT_REQUIRED if it is not allowed or the helper is missing.
        """
        raise NotImplementedError
