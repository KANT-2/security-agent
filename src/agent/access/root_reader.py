from agent.access.command_result import CommandResult
from agent.access.read_command import ReadCommand
from agent.access.root_grant_store import RootGrantStore
from agent.access.root_request import RootRequest
from agent.access.ssh_session import SshSession

# Details of the ROOT_REQUIRED unknowns the reader raises. Only NOT_ALLOWED is worth asking the
# user about: a server without the helper cannot read the file whatever they decide (SRV-05).
NOT_ALLOWED = "not allowed"
NO_HELPER = "no read helper"


class RootReader:
    """Reads files as root through the helper on the server."""

    def __init__(self, session: SshSession, grants: RootGrantStore, *, scheduled: bool) -> None:
        self.session = session
        self.grants = grants
        self.scheduled = scheduled

    async def run(self, request: RootRequest, command: ReadCommand) -> CommandResult:
        """Run a command through the helper if the user has allowed it.

        Raises UnknownError with ROOT_REQUIRED: with the detail NO_HELPER if the server has no
        helper, and NOT_ALLOWED if the user has not allowed the request. The subject is the fact.
        """
        raise NotImplementedError
