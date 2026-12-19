from agent.access.command_result import CommandResult
from agent.access.commands import ROOT_HELPER, root_helper_version
from agent.access.read_command import ReadCommand
from agent.access.root_grant_store import RootGrantStore
from agent.access.root_request import RootRequest
from agent.access.ssh_session import SshSession
from agent.results import UnknownError, UnknownReason

# Details of the ROOT_REQUIRED unknowns the reader raises. Only NOT_ALLOWED is worth asking the
# user about: a server without the helper cannot read the file whatever they decide (SRV-05).
NOT_ALLOWED = "not allowed"
NO_HELPER = "no read helper"

# How every command run as root begins: sudo, never asking for a password, and the helper.
THROUGH_HELPER = ("sudo", "-n", ROOT_HELPER)


class RootReader:
    """Reads files as root through the helper on the server."""

    def __init__(self, session: SshSession, grants: RootGrantStore, *, scheduled: bool) -> None:
        self.session = session
        self.grants = grants
        self.scheduled = scheduled
        # Whether the server has the helper, asked once a session.
        self._helper: bool | None = None

    async def run(self, request: RootRequest, command: ReadCommand) -> CommandResult:
        """Run a command through the helper if the user has allowed it.

        Raises UnknownError with ROOT_REQUIRED: with the detail NO_HELPER if the server has no
        helper, and NOT_ALLOWED if the user has not allowed the request. The subject is the fact.
        Whether the server has the helper is asked first, so a server without it records no use
        and asks nobody. Only commands of the helper run here.
        """
        if command.arguments[: len(THROUGH_HELPER)] != THROUGH_HELPER:
            raise ValueError("Only the read helper runs as root")
        if not await self._has_helper():
            raise _root_required(request, NO_HELPER)
        if not self.grants.use(request, scheduled=self.scheduled):
            raise _root_required(request, NOT_ALLOWED)
        result = await self.session.run(command)
        if _refused_by_sudo(result):
            # The sudo rule went away since the helper answered.
            raise _root_required(request, NO_HELPER)
        return result

    async def _has_helper(self) -> bool:
        if self._helper is None:
            result = await self.session.run(root_helper_version())
            self._helper = result.exit_code == 0
        return self._helper


def _refused_by_sudo(result: CommandResult) -> bool:
    """Whether sudo refused to start the helper: no rule for it, or no sudo at all."""
    return result.exit_code != 0 and (
        result.exit_code == 127 or result.stderr.lstrip().startswith("sudo:")
    )


def _root_required(request: RootRequest, detail: str) -> UnknownError:
    return UnknownError(request.fact, UnknownReason.ROOT_REQUIRED, detail)
