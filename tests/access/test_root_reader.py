import asyncio
from unittest.mock import create_autospec

import pytest

from agent.access import (
    NO_RULE,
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
# Asking sudo whether the server has the rule of sshd's records.
ASK = str(commands.sudo_allows(commands.sshd_logins().sudo))


@pytest.fixture
def session():
    """A session whose sudo has the rule, unless a test says otherwise."""
    session = create_autospec(SshSession, instance=True)
    answers = {
        ASK: CommandResult(0, f"{commands.JOURNALCTL} -b ...\n", ""),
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


@pytest.mark.parametrize("case", ["denied", "not decided", "no sudo rule"])
def test_missing_permission_is_reported_as_root_required(session, grants, case):
    """Nothing is read in any of these cases."""
    if case == "no sudo rule":
        message = "sudo: a password is required\n"
        session.answers[ASK] = CommandResult(1, "", message)
    else:
        grants.use.return_value = False
    reader = RootReader(session, grants, scheduled=True)
    with pytest.raises(UnknownError) as raised:
        asyncio.run(reader.run(REQUEST, commands.sshd_logins()))
    unknown = raised.value.unknown
    assert (unknown.subject, unknown.reason) == ("sshd logins", UnknownReason.ROOT_REQUIRED)
    assert unknown.detail == (NO_RULE if case == "no sudo rule" else NOT_ALLOWED)
    assert ran(session) == [ASK]
    # A server without the rule records no use: nobody is asked about it (SRV-05).
    assert grants.use.called is (case != "no sudo rule")


def test_allowed_command_runs_and_its_use_is_recorded(session, grants):
    reader = RootReader(session, grants, scheduled=True)
    result = asyncio.run(reader.run(REQUEST, commands.sshd_logins()))
    assert result.exit_code == 0
    grants.use.assert_called_once_with(REQUEST, scheduled=True)
    # sudo is asked once a session for each rule.
    asyncio.run(reader.run(REQUEST, commands.sshd_logins()))
    assert ran(session).count(ASK) == 1
    settings = commands.sshd_settings()
    session.answers[str(commands.sudo_allows(settings.sudo))] = CommandResult(1, "", "")
    with pytest.raises(UnknownError):
        asyncio.run(reader.run(REQUEST, settings))
    assert str(settings) not in ran(session)


def test_only_commands_with_a_sudo_rule_run_as_root(session, grants):
    reader = RootReader(session, grants, scheduled=False)
    with pytest.raises(ValueError):
        asyncio.run(reader.run(REQUEST, commands.os_release()))
    session.run.assert_not_called()


def test_a_sudo_rule_taken_away_meanwhile_is_no_rule(session, grants):
    session.answers[str(commands.sshd_logins())] = CommandResult(1, "", "sudo: not allowed\n")
    reader = RootReader(session, grants, scheduled=True)
    with pytest.raises(UnknownError) as raised:
        asyncio.run(reader.run(REQUEST, commands.sshd_logins()))
    assert raised.value.unknown.detail == NO_RULE
