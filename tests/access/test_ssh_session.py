import asyncio
import socket
import sys
import time
from dataclasses import replace

import asyncssh
import pytest

from agent.access import OperatingSystem, ReadCommand, SshSession
from agent.results import UnknownError, UnknownReason

SLEEP = ReadCommand(("sleep", "600"), 0.5)
# Windows answers a refused connection only after about two seconds of retries; Linux at once.
REFUSAL_SECONDS = 5.0


async def _detect(server):
    async with SshSession(server) as session:
        return await OperatingSystem.detect(session)


async def _failure(server, command=None):
    """The Unknown a session raises for its first command."""
    async with SshSession(server) as session:
        with pytest.raises(UnknownError) as raised:
            if command is None:
                await OperatingSystem.detect(session)
            else:
                await session.run(command)
    return raised.value.unknown


def _public(key):
    return key.export_public_key("openssh").decode().strip()


def test_registered_server_is_read_with_its_key(lab):
    system = lab.run(_detect)
    assert system == OperatingSystem(
        "debian", "12", "Debian GNU/Linux 12 (bookworm)", "6.1.0-21-amd64"
    )
    assert lab.commands == [
        "sh -c 'uname -r && { cat /etc/os-release 2>/dev/null || cat /usr/lib/os-release; }'"
    ]


def test_server_with_another_host_key_is_not_logged_in_to(lab):
    """The session stops before authentication and reports HOST_KEY_MISMATCH."""
    other = _public(asyncssh.generate_private_key("ssh-ed25519"))
    unknown = lab.run(lambda server: _failure(replace(server, host_key=other)))
    assert unknown.reason is UnknownReason.HOST_KEY_MISMATCH
    assert unknown.subject == "web1"
    assert lab.attempts == [] and lab.commands == []


def test_host_key_of_another_type_is_a_mismatch(lab):
    """A server that no longer has a key of the stored type is refused the same way (SRV-02)."""
    other = _public(asyncssh.generate_private_key("ecdsa-sha2-nistp256"))
    unknown = lab.run(lambda server: _failure(replace(server, host_key=other)))
    assert unknown.reason is UnknownReason.HOST_KEY_MISMATCH
    assert lab.attempts == []


def test_password_only_server_fails(lab):
    """No password is ever tried, and the reason is reported."""
    lab.password_only = True
    unknown = lab.run(_failure)
    assert unknown.reason is UnknownReason.CONNECTION_FAILED
    assert unknown.detail == "the server did not accept the registered key"
    assert [kind for kind, _ in lab.attempts] == ["begin"]


@pytest.mark.skipif(
    sys.platform == "win32",
    reason="The stand-in ssh-agent needs a Unix socket, which asyncio cannot serve on Windows",
)
def test_only_the_registered_key_is_used(lab, tmp_path, monkeypatch):
    """ssh-agent and the default keys of the account are ignored."""
    home = tmp_path / "home"
    (home / ".ssh").mkdir(parents=True)
    default, default_path = lab.new_key("home/.ssh/id_ed25519")
    (home / ".ssh" / "config").write_text(f"Host *\n  IdentityFile {default_path}\n  User root\n")
    monkeypatch.setenv("HOME", str(home))
    agent_used = []

    async def body(server):
        # An ssh-agent that records being asked. Only the account's own key is authorized.
        agent = await asyncio.start_unix_server(
            lambda reader, writer: agent_used.append(True) or writer.close(),
            str(tmp_path / "agent.sock"),
        )
        monkeypatch.setenv("SSH_AUTH_SOCK", str(tmp_path / "agent.sock"))
        try:
            return await _failure(server)
        finally:
            agent.close()

    registered = lab.authorized.pop()
    lab.authorized.append(default)
    unknown = lab.run(body)
    assert unknown.reason is UnknownReason.CONNECTION_FAILED
    assert agent_used == []
    offered = {value for kind, value in lab.attempts if kind == "publickey"}
    assert offered == {registered.get_fingerprint("sha256")}
    assert ("begin", "scan") in lab.attempts


def test_encrypted_or_missing_key_is_reported_without_connecting(lab, tmp_path):
    encrypted = tmp_path / "encrypted"
    key = asyncssh.generate_private_key("ssh-ed25519")
    key.write_private_key(encrypted, "pkcs8-pem", passphrase="x")
    for path in (encrypted, tmp_path / "missing"):
        unknown = lab.run(lambda server, path=path: _failure(replace(server, key_path=path)))
        assert unknown.reason is UnknownReason.CONNECTION_FAILED
        assert "registered key file" in unknown.detail
    assert lab.attempts == []


def _closed_port():
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


async def _silent_server(body):
    """A server that accepts connections and never says anything."""
    # The writers are kept: a writer that is collected closes its connection.
    held = []
    server = await asyncio.start_server(lambda *stream: held.append(stream), "127.0.0.1", 0)
    try:
        return await body(server.sockets[0].getsockname()[1])
    finally:
        server.close()


@pytest.mark.parametrize("reason", ["connection failed", "timed out", "host key mismatch"])
def test_failure_is_reported_as_unknown(lab, monkeypatch, reason):
    """Each failure raises UnknownError with its own reason."""
    limit = REFUSAL_SECONDS if reason == "connection failed" else 0.5
    monkeypatch.setattr("agent.access.ssh_session.CONNECT_TIMEOUT_SECONDS", limit)
    other = _public(asyncssh.generate_private_key("ssh-ed25519"))
    lab.answers[str(SLEEP)] = None

    async def body(server):
        if reason == "connection failed":
            return await _failure(replace(server, port=_closed_port()))
        if reason == "timed out":
            return await _failure(server, SLEEP)
        return await _failure(replace(server, host_key=other))

    unknown = lab.run(body)
    assert unknown.reason == UnknownReason(reason)
    assert unknown.subject == "web1"
    # An Unknown never holds the address (SEC-04).
    assert "127.0.0.1" not in unknown.detail


def test_unresponsive_server_ends_within_the_time_limit(lab, monkeypatch):
    """A command that never finishes is stopped."""
    monkeypatch.setattr("agent.access.ssh_session.CONNECT_TIMEOUT_SECONDS", 0.5)
    lab.answers[str(SLEEP)] = None
    started = time.monotonic()
    unknown = lab.run(lambda server: _failure(server, SLEEP))
    assert unknown.reason is UnknownReason.TIMED_OUT
    assert unknown.detail == "the command did not finish within 0.5 seconds"

    async def silent(server):
        return await _silent_server(lambda port: _failure(replace(server, port=port)))

    unknown = lab.run(silent)
    assert unknown.reason is UnknownReason.TIMED_OUT
    assert unknown.detail == "no connection within 0.5 seconds"
    assert time.monotonic() - started < 5


def test_session_connects_once_and_only_when_a_command_runs(lab):
    async def body(server):
        async with SshSession(server) as session:
            await session.close()
            first = await session.run(ReadCommand(("true",), 5))
            second = await session.run(ReadCommand(("false",), 5))
        return first, second

    lab.answers.update({"true": (0, "yes\n"), "false": (1, "")})
    first, second = lab.run(body)
    assert (first.exit_code, first.stdout, second.exit_code) == (0, "yes\n", 1)
    assert [kind for kind, _ in lab.attempts].count("begin") == 1


@pytest.mark.skip(reason="SEC-01: to do")
def test_scan_leaves_the_server_unchanged():
    """File contents and modes on the test server are the same before and after."""
    raise NotImplementedError


@pytest.mark.skip(reason="SRV-03: to do")
def test_restricted_key_still_collects():
    """With only the documented account and `restrict` key on the test server, collection works."""
    raise NotImplementedError


@pytest.mark.skip(reason="SRV-03: to do")
def test_restricted_key_cannot_forward_or_get_a_terminal():
    """Port forwarding and pty allocation are refused by the test server."""
    raise NotImplementedError
