"""CHK-01: the attributes of a file, read with stat on this computer and on the test SSH server."""

import asyncio
import os
import pwd
import subprocess
from unittest.mock import create_autospec

import pytest

from agent.access import CommandResult, RootReader, RootRequest, SshSession, Target, commands
from agent.access.commands import ROOT_HELPER_REFUSED
from agent.probes import FactSpec, FactType
from agent.probes.file_probe import FileProbe
from agent.results import UnknownError, UnknownReason
from agent.servers import Server

SERVER = Server("web1", "web1.internal", "scan", "/keys/scan", "ssh-ed25519 AAAA")
DENIED = "stat: cannot statx '/root/x': Permission denied\n"
SHAPES = {
    "exists": FactType.BOOLEAN,
    "type": FactType.CHOICE,
    "owner": FactType.TEXT,
    "group": FactType.TEXT,
    "mode": FactType.NUMBER,
}


class LocalSession:
    """Runs each command on this computer, as the arguments it would run on a server."""

    def __init__(self):
        self.commands = []

    async def run(self, command):
        self.commands.append(command)
        done = await asyncio.to_thread(
            subprocess.run, list(command.arguments), capture_output=True, text=True, check=False
        )
        return CommandResult(done.returncode, done.stdout, done.stderr)


def spec(path, key, **changes):
    return FactSpec(f"f.{key}", "file", str(path), SHAPES[key], key=key, **changes)


def read(session, fact, root=None):
    target = Target(SERVER, session, root or create_autospec(RootReader, instance=True))
    return asyncio.run(FileProbe().read(target, fact))


def test_attributes_are_read(tmp_path):
    """Existence, type, owner, group and mode are correct (2026-12-19: names, and bits)."""
    me = pwd.getpwuid(os.getuid()).pw_name
    conf = tmp_path / "app.conf"
    conf.write_text("password = hunter2\n")
    conf.chmod(0o640)
    (tmp_path / "link").symlink_to(conf)
    (tmp_path / "empty").touch()
    session = LocalSession()
    for path in (conf, tmp_path / "link"):
        assert read(session, spec(path, "exists")) is True
        assert read(session, spec(path, "type")) == "file"
        assert read(session, spec(path, "owner")) == me
        assert read(session, spec(path, "mode")) == 0o640
    assert read(session, spec(tmp_path / "empty", "type")) == "file"
    assert read(session, spec(tmp_path, "type")) == "directory"
    assert read(session, spec("/dev/null", "type")) == "character device"
    assert read(session, spec("/dev/null", "owner")) == "root"
    assert read(session, spec(tmp_path / "missing", "exists")) is False
    assert read(session, spec(tmp_path / "app.conf" / "x", "exists")) is False
    # Only stat ran: nothing that reads contents.
    assert {command.arguments[2] for command in session.commands} == {"stat"}


def test_a_missing_file_has_no_other_attribute(tmp_path):
    with pytest.raises(UnknownError) as raised:
        read(LocalSession(), spec(tmp_path / "missing", "owner"))
    assert raised.value.unknown.detail == "there is no such file"


def test_a_number_without_a_name_keeps_its_number(lab):
    path = "/srv/app.conf"
    lab.answers[str(commands.file_status(path))] = (
        0,
        "600 4321 4321 UNKNOWN UNKNOWN regular file\n",
    )

    async def owner(server):
        async with SshSession(server) as session:
            target = Target(server, session, create_autospec(RootReader, instance=True))
            return await FileProbe().read(target, spec(path, "owner"))

    assert lab.run(owner) == "4321"


@pytest.mark.skip(reason="CHK-06: to do")
def test_only_the_value_of_the_key_leaves_the_probe():
    """A test password elsewhere in the file is in neither the value, the logs nor any error.

    It waits for the first parser, which waits for the first catalog (CHK-06).
    """
    raise NotImplementedError


@pytest.mark.parametrize("path", ["/etc/shadow", "/home/scan/.ssh/id_ed25519", "/srv/app/.env"])
def test_secret_file_is_never_read(path):
    """Only attributes are read; no command that reads contents runs (CHK-06)."""
    session = create_autospec(SshSession, instance=True)
    session.run.return_value = CommandResult(0, "640 0 42 root shadow regular file\n", "")
    assert read(session, spec(path, "mode")) == 0o640
    session.run.assert_called_once_with(commands.file_status(path))
    # The catalog refuses a parser on a secret file; the probe refuses it too, before running
    # anything.
    session.run.reset_mock()
    secret = FactSpec("f.k", "file", path, FactType.TEXT, key="root", parser="passwd", reason="r")
    with pytest.raises(UnknownError) as raised:
        read(session, secret)
    assert raised.value.unknown.detail == "a secret file is never read"
    session.run.assert_not_called()


def test_what_the_account_cannot_reach_is_read_with_the_users_leave():
    """SRV-05: the helper reads it, for exactly the request the user decides on."""
    session = create_autospec(SshSession, instance=True)
    session.run.return_value = CommandResult(1, "", DENIED)
    root = create_autospec(RootReader, instance=True)
    root.run.return_value = CommandResult(0, "600 0 0 root root regular file\n", "")
    fact = spec("/root/x", "mode")
    assert read(session, fact, root) == 0o600
    root.run.assert_called_once_with(
        RootRequest("web1", "f.mode", "/root/x"), commands.root_file_status("/root/x")
    )

    # A fact that needs root goes to the helper first.
    session.run.reset_mock()
    assert read(session, spec("/root/x", "mode", root=True), root) == 0o600
    session.run.assert_not_called()

    # Off the helper's allow list, it is unknown and says why.
    root.run.return_value = CommandResult(ROOT_HELPER_REFUSED, "", "vuln-agent-read: no\n")
    with pytest.raises(UnknownError) as raised:
        read(session, fact, root)
    assert raised.value.unknown.reason is UnknownReason.ROOT_REQUIRED
    assert raised.value.unknown.detail == "not on the read helper's allow list"


def test_without_the_users_leave_it_is_unknown_for_the_user_to_be_asked():
    session = create_autospec(SshSession, instance=True)
    session.run.return_value = CommandResult(1, "", DENIED)
    root = create_autospec(RootReader, instance=True)
    root.run.side_effect = UnknownError("f.mode", UnknownReason.ROOT_REQUIRED, "not allowed")
    with pytest.raises(UnknownError) as raised:
        read(session, spec("/root/x", "mode"), root)
    assert raised.value.unknown.detail == "not allowed"


@pytest.mark.parametrize(
    "result",
    [
        CommandResult(0, "secret = hunter2\n", ""),
        CommandResult(0, "rwx 0 0 root root regular file\n", ""),
        CommandResult(0, "644 0 0 root root door\n", ""),
        CommandResult(1, "", "stat: hunter2: Input/output error\n"),
    ],
)
def test_output_that_is_not_attributes_is_unknown_and_not_repeated(result):
    session = create_autospec(SshSession, instance=True)
    session.run.return_value = result
    with pytest.raises(UnknownError) as raised:
        read(session, spec("/srv/x", "mode"))
    assert raised.value.unknown.reason is UnknownReason.COLLECTION_FAILED
    assert "hunter2" not in str(raised.value) + raised.value.unknown.detail
