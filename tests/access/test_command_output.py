"""SEC-06: a server decides how much a command prints, so what is kept has a limit."""

import asyncio
import time

import asyncssh
import pytest

from agent.access import CommandResult, ReadCommand, SshSession, commands
from agent.access.command_output import CommandOutput
from agent.access.read_command import MOST_OUTPUT
from agent.results import UnknownError, UnknownReason

MIB = 1024 * 1024


@pytest.mark.parametrize("stream", ["", " >&2"])
def test_endless_output_is_stopped_and_the_next_command_runs(openssh, stream):
    """The command would run for a minute: it is cut at its limit, long before."""
    endless = ReadCommand(("sh", "-c", f"while :; do printf %01000d 0; done{stream}"), 60, (), MIB)

    async def body():
        async with SshSession(openssh.server()) as session:
            started = time.monotonic()
            with pytest.raises(UnknownError) as raised:
                await session.run(endless)
            took = time.monotonic() - started
            return raised.value.unknown, took, await session.run(ReadCommand(("echo", "on"), 10))

    unknown, took, after = asyncio.run(body())
    assert (unknown.subject, unknown.reason) == ("web1", UnknownReason.COLLECTION_FAILED)
    assert unknown.detail == "the command printed more than 1 MiB"
    assert took < 20
    assert after == CommandResult(0, "on\n", "")


def test_output_up_to_the_limit_is_kept_whole(openssh):
    """Both streams together, and text that is not UTF-8 keeps a mark where it was."""
    script = "head -c 1000000 /dev/zero | tr '\\0' a; printf '\\377' ; printf no >&2; exit 3"
    command = ReadCommand(("sh", "-c", script), 20, (), 1_000_003)

    async def body():
        async with SshSession(openssh.server()) as session:
            return await session.run(command)

    assert asyncio.run(body()) == CommandResult(3, "a" * 1_000_000 + "\ufffd", "no")


def test_nothing_is_kept_past_the_limit():
    async def body():
        output = CommandOutput(4)
        output.data_received(b"abc", None)
        output.data_received(b"de", asyncssh.EXTENDED_DATA_STDERR)
        output.data_received(b"f" * MIB, None)
        return output

    output = asyncio.run(body())
    assert output.exceeded
    assert (bytes(output.stdout), bytes(output.stderr)) == (b"", b"")


def test_every_command_has_a_limit():
    """Only the library searches, which read many files, may print more than the others."""
    assert commands.list_dpkg_packages().most_output == MOST_OUTPUT == 16 * MIB
    assert commands.find_npm_packages(["/srv"]).most_output == 64 * MIB
