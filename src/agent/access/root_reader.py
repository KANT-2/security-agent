import asyncio

from agent.access.command_result import CommandResult
from agent.access.commands import sudo_allows
from agent.access.read_command import ReadCommand
from agent.access.root_grant_store import RootGrantStore
from agent.access.root_request import RootRequest
from agent.access.ssh_session import SshSession
from agent.results import UnknownError, UnknownReason

# Details of the ROOT_REQUIRED unknowns the reader raises. Only NOT_ALLOWED is worth asking the
# user about: without a sudo rule the server cannot read it whatever they decide (SRV-05).
NOT_ALLOWED = "not allowed"
NO_RULE = "no sudo rule"


class RootReader:
    """Runs commands as root through the sudo rules on the server, with the user's leave."""

    def __init__(self, session: SshSession, grants: RootGrantStore, *, scheduled: bool) -> None:
        self.session = session
        self.grants = grants
        self.scheduled = scheduled
        # Whether the server has the sudo rule of each command, asked once a session.
        self._rules: dict[tuple[str, ...], bool] = {}

    async def run(self, request: RootRequest, command: ReadCommand) -> CommandResult:
        """Run a command as root if the server has its sudo rule and the user has allowed it.

        Raises UnknownError with ROOT_REQUIRED: with the detail NO_RULE if the server has no sudo
        rule for the command, and NOT_ALLOWED if the user has not allowed the request. The subject
        is the fact. Whether the server has the rule is asked first, so a server without it
        records no use and asks nobody. Only commands with a sudo rule run here.
        """
        if not command.sudo:
            raise ValueError("Only a command with a sudo rule runs as root")
        if not await self._has_rule(command.sudo):
            raise _root_required(request, NO_RULE)
        if not await asyncio.to_thread(self.grants.use, request, scheduled=self.scheduled):
            raise _root_required(request, NOT_ALLOWED)
        result = await self.session.run(command)
        if _refused_by_sudo(result):
            # The rule went away since sudo answered.
            raise _root_required(request, NO_RULE)
        return result

    async def _has_rule(self, rule: tuple[str, ...]) -> bool:
        if rule not in self._rules:
            result = await self.session.run(sudo_allows(rule))
            self._rules[rule] = result.exit_code == 0
        return self._rules[rule]


def _refused_by_sudo(result: CommandResult) -> bool:
    """Whether sudo refused to run the command: no rule for it, or no sudo at all."""
    return result.exit_code != 0 and (
        result.exit_code == 127 or result.stderr.lstrip().startswith("sudo:")
    )


def _root_required(request: RootRequest, detail: str) -> UnknownError:
    return UnknownError(request.fact, UnknownReason.ROOT_REQUIRED, detail)
