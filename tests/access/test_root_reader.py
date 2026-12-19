import asyncio
from unittest.mock import create_autospec

import pytest

from agent.access import (
    NO_HELPER,
    NOT_ALLOWED,
    CommandResult,
    RootGrantStore,
    RootReader,
    RootRequest,
    SshSession,
    commands,
)
from agent.results import UnknownError, UnknownReason

REQUEST = RootRequest("web1", "sshd logins", "sshd authentication log")


@pytest.fixture
def session():
    """A session where the helper answers, unless a test says otherwise."""
    session = create_autospec(SshSession, instance=True)
    answers = {
        str(commands.root_helper_version()): CommandResult(0, "1\n", ""),
        str(commands.sshd_logins()): CommandResult(0, "", ""),
    }
    session.run.side_effect = lambda command: answers[str(command)]
    session.answers = answers
    return session


@pytest.fixture
def grants():
    grants = create_autospec(RootGrantStore, instance=True)
    grants.use.return_value = True
    return grants


def ran(session):
    return [str(call.args[0]) for call in session.run.call_args_list]


@pytest.mark.parametrize("case", ["denied", "not decided", "helper not installed"])
def test_missing_permission_is_reported_as_root_required(session, grants, case):
    """Nothing is read in any of these cases."""
    if case == "helper not installed":
        message = "sudo: a password is required\n"
        session.answers[str(commands.root_helper_version())] = CommandResult(1, "", message)
    else:
        grants.use.return_value = False
    reader = RootReader(session, grants, scheduled=True)
    with pytest.raises(UnknownError) as raised:
        asyncio.run(reader.run(REQUEST, commands.sshd_logins()))
    unknown = raised.value.unknown
    assert (unknown.subject, unknown.reason) == ("sshd logins", UnknownReason.ROOT_REQUIRED)
    assert unknown.detail == (NO_HELPER if case == "helper not installed" else NOT_ALLOWED)
    assert ran(session) == [str(commands.root_helper_version())]
    # A server without the helper records no use: nobody is asked about it (SRV-05).
    assert grants.use.called is (case != "helper not installed")


def test_allowed_command_runs_and_its_use_is_recorded(session, grants):
    reader = RootReader(session, grants, scheduled=True)
    result = asyncio.run(reader.run(REQUEST, commands.sshd_logins()))
    assert result.exit_code == 0
    grants.use.assert_called_once_with(REQUEST, scheduled=True)
    # The helper is asked for once a session.
    asyncio.run(reader.run(REQUEST, commands.sshd_logins()))
    assert ran(session).count(str(commands.root_helper_version())) == 1


def test_only_the_helper_runs_as_root(session, grants):
    reader = RootReader(session, grants, scheduled=False)
    with pytest.raises(ValueError):
        asyncio.run(reader.run(REQUEST, commands.os_release()))
    session.run.assert_not_called()


def test_a_sudo_rule_taken_away_meanwhile_is_no_helper(session, grants):
    session.answers[str(commands.sshd_logins())] = CommandResult(1, "", "sudo: not allowed\n")
    reader = RootReader(session, grants, scheduled=True)
    with pytest.raises(UnknownError) as raised:
        asyncio.run(reader.run(REQUEST, commands.sshd_logins()))
    assert raised.value.unknown.detail == NO_HELPER
