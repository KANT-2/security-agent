"""CHK-01: whether a service runs, read by the real command with fake service managers."""

import asyncio
import shutil
import subprocess
from unittest.mock import create_autospec

import pytest

from agent.access import CommandResult, RootReader, SshSession, Target, commands
from agent.probes import FactSpec, FactType
from agent.probes.service_probe import ServiceProbe
from agent.results import UnknownError
from agent.servers import Server

SERVER = Server("web1", "web1.internal", "scan", "/keys/scan", "ssh-ed25519 AAAA")

SYSTEMCTL = """#!/bin/sh
case "$1" in
  show) echo "LoadState=$LOAD" ;;
  is-active) echo "$ACTIVE"; [ "$ACTIVE" = active ] ;;
esac
"""
RC_SERVICE = """#!/bin/sh
case "$1" in
  --exists) [ "$EXISTS" = yes ] ;;
  *) [ "$2" = status ] && exit "$STATUS" ;;
esac
"""


class FakeServer:
    """Runs the command on this computer with only a fake service manager on PATH."""

    def __init__(self, folder, manager, **state):
        folder.mkdir()
        if manager:
            script = folder / manager
            script.write_text(SYSTEMCTL if manager == "systemctl" else RC_SERVICE)
            script.chmod(0o755)
        self.environment = {"PATH": str(folder), **state}
        self.commands = []

    async def run(self, command):
        self.commands.append(command)
        # The shell is found here; the commands it runs are found on the fake PATH.
        arguments = [shutil.which(command.arguments[0]), *command.arguments[1:]]
        done = await asyncio.to_thread(
            subprocess.run,
            arguments,
            capture_output=True,
            text=True,
            env=self.environment,
            check=False,
        )
        return CommandResult(done.returncode, done.stdout, done.stderr)


def read(session, name, key):
    fact = FactSpec(f"s.{key}", "service", name, FactType.BOOLEAN, key=key)
    target = Target(SERVER, session, create_autospec(RootReader, instance=True))
    return asyncio.run(ServiceProbe().read(target, fact))


@pytest.mark.parametrize(
    ("manager", "state", "exists", "running"),
    [
        ("systemctl", {"LOAD": "loaded", "ACTIVE": "active"}, True, True),
        ("systemctl", {"LOAD": "loaded", "ACTIVE": "inactive"}, True, False),
        ("systemctl", {"LOAD": "loaded", "ACTIVE": "failed"}, True, False),
        ("systemctl", {"LOAD": "masked", "ACTIVE": "inactive"}, True, False),
        ("systemctl", {"LOAD": "not-found", "ACTIVE": "inactive"}, False, False),
        ("rc-service", {"EXISTS": "yes", "STATUS": "0"}, True, True),
        ("rc-service", {"EXISTS": "yes", "STATUS": "3"}, True, False),
        ("rc-service", {"EXISTS": "yes", "STATUS": "32"}, True, False),
        ("rc-service", {"EXISTS": "no", "STATUS": "0"}, False, False),
    ],
)
def test_running_and_stopped_services_differ(tmp_path, manager, state, exists, running):
    """For systemd and OpenRC."""
    server = FakeServer(tmp_path / "bin", manager, **state)
    assert read(server, "sshd", "exists") is exists
    assert read(server, "sshd", "running") is running


def test_without_a_service_manager_it_is_unknown(tmp_path):
    with pytest.raises(UnknownError) as raised:
        read(FakeServer(tmp_path / "bin", None), "sshd", "running")
    assert raised.value.unknown.detail == "neither systemd nor OpenRC was found"


@pytest.mark.parametrize(
    "output",
    [
        "manager\tsystemd\nload\tLoadState=loaded\nactive\tsomething new\n",
        "manager\tsystemd\nload\t\nactive\tactive\n",
        "manager\topenrc\nexists\tyes\nstatus\t4\n",
        "manager\tupstart\n",
    ],
)
def test_an_unclear_answer_is_unknown(output):
    """CHK-04: what cannot be told is not taken as stopped."""
    session = create_autospec(SshSession, instance=True)
    session.run.return_value = CommandResult(0, output, "")
    with pytest.raises(UnknownError) as raised:
        read(session, "sshd", "running")
    assert raised.value.unknown.detail == "the service manager's answer was unclear"


@pytest.mark.parametrize("name", ["-h", "a b", "$(id)", "nginx;id", ""])
def test_only_a_service_name_reaches_the_command(name):
    session = create_autospec(SshSession, instance=True)
    with pytest.raises(UnknownError):
        read(session, name, "running")
    session.run.assert_not_called()
    with pytest.raises(ValueError):
        commands.service_status(name)


def test_the_test_ssh_server_answers_as_a_systemd_server(lab):
    """CHK-01: read through SSH, as a scan does."""
    lab.answers[str(commands.service_status("ssh"))] = (
        0,
        "manager\tsystemd\nload\tLoadState=loaded\nactive\tactive\n",
    )

    async def running(server):
        fact = FactSpec("ssh.running", "service", "ssh", FactType.BOOLEAN, key="running")
        async with SshSession(server) as session:
            target = Target(server, session, create_autospec(RootReader, instance=True))
            return await ServiceProbe().read(target, fact)

    assert lab.run(running) is True


RUNNING = FactSpec("services.running", "service", "", FactType.TEXT, "all_running", many=True)
UNITS = """\
dev-sda\\x2d1@x.service     loaded active running A device
docker.socket             loaded active running Docker Socket
postgresql.service        loaded active exited  PostgreSQL RDBMS
postgresql@15-main.service loaded active running PostgreSQL Cluster 15-main

ssh.service               loaded active running OpenBSD Secure Shell server
"""


def read_running(result):
    session = create_autospec(SshSession, instance=True)
    session.run.return_value = result
    target = Target(SERVER, session, create_autospec(RootReader, instance=True))
    value = asyncio.run(ServiceProbe().read(target, RUNNING))
    session.run.assert_called_once_with(commands.running_services())
    return value


def test_the_services_that_run_are_listed_as_packages_name_them():
    """#99: an instance by its service, and a socket as the service it starts."""
    assert read_running(CommandResult(0, UNITS, "")) == ("docker", "postgresql", "ssh")
    assert RUNNING.accepts(read_running(CommandResult(0, "", "")))


@pytest.mark.parametrize(
    "result",
    [
        CommandResult(127, "", "systemctl: not found"),
        CommandResult(1, UNITS, "Failed to connect to bus"),
        CommandResult(0, "ssh;id.service loaded active running x\n", ""),
    ],
)
def test_a_list_of_services_that_is_not_whole_is_unknown(result):
    with pytest.raises(UnknownError):
        read_running(result)
