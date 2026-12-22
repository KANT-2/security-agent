"""REM-01: what runs approved commands on a server. Only on the test SSH servers."""

import ast
import asyncio
import inspect
import subprocess
from pathlib import Path

import asyncssh
import pytest

import agent
from agent.access import KeyFolder, UnlockedKeys, WorkOutput, WorkSession, work_output
from agent.access.work_session import LOGIN_SHELL
from agent.results import UnknownError, UnknownReason
from agent.servers import ServerError, WorkAccount

PASSPHRASE = "a long passphrase"


def _session(openssh, **changes):
    key = asyncssh.read_private_key(str(openssh.key_path))
    # The scan account registered is another one: the work account is who logs in.
    server = openssh.server(user="somebody-else", **changes)
    return WorkSession(server, WorkAccount("web1", openssh.user, openssh.key_path), key)


def _run(openssh, command, limit=work_output.MOST_OUTPUT):
    async def body():
        output = WorkOutput(limit)
        async with _session(openssh) as session:
            code = await asyncio.wait_for(session.run_approved(command, output), 30)
        return code, output.text, output.cut

    return asyncio.run(body())


def test_a_command_runs_exactly_as_written_in_bash(openssh, tmp_path):
    """Quotes, line breaks and bash's own syntax reach bash as they are."""
    note = tmp_path / "it's here.txt"
    command = (
        f"set -euo pipefail\nwords=(\"one  two\" '$HOME')\n"
        f'printf "%s\\n" "${{words[@]}}" | tee "{note}"\necho failed >&2\nexit 3'
    )
    code, text, cut = _run(openssh, command)
    assert (code, cut) == (3, False)
    assert note.read_text() == "one  two\n$HOME\n"
    assert sorted(text.splitlines()) == ["$HOME", "failed", "one  two"]


def test_a_command_that_asks_gets_no_input_and_no_terminal(openssh):
    code, text, _ = _run(openssh, 'read -r answer; echo "read: $?"; tty')
    assert code == 1
    assert "read: 1" in text and "not a tty" in text


def test_much_output_keeps_its_end_and_does_not_stop_the_command(openssh, tmp_path):
    done = tmp_path / "done"
    code, text, cut = _run(openssh, f"seq 1 50000; touch {done}; echo the end", limit=1000)
    assert code == 0 and cut and done.exists()
    assert len(text) == 1000 and text.endswith("50000\nthe end\n")


def test_a_program_left_in_the_background_does_not_hold_the_command_open(openssh, monkeypatch):
    monkeypatch.setattr(work_output, "REST_SECONDS", 0.2)
    code, text, _ = _run(openssh, "sleep 20 & echo started")
    assert (code, text) == (0, "started\n")


def test_a_lost_connection_is_an_unknown_end(openssh):
    # The session's own sshd process is the parent of the shell that runs the command.
    code, _, _ = _run(openssh, 'kill -9 "$(ps -o ppid= -p "$PPID" | tr -d " ")" "$PPID"; sleep 5')
    assert code is None


def test_a_server_with_another_host_key_runs_nothing(openssh):
    other = asyncssh.generate_private_key("ssh-ed25519").export_public_key("openssh").decode()

    async def body():
        async with _session(openssh, host_key=other) as session:
            await session.connect()

    with pytest.raises(UnknownError) as raised:
        asyncio.run(body())
    assert raised.value.unknown.reason is UnknownReason.HOST_KEY_MISMATCH


def test_a_work_key_is_locked_with_its_passphrase(lab, tmp_path):
    folder = KeyFolder(tmp_path / "keys")
    path = folder.create_locked("web1", PASSPHRASE)
    assert path.stat().st_mode & 0o777 == 0o600
    assert folder.authorized_key(path).endswith(" vuln-agent-work")
    for file in path.parent.iterdir():
        assert PASSPHRASE.encode() not in file.read_bytes()
    with pytest.raises(asyncssh.KeyImportError):
        asyncssh.read_private_key(str(path))

    now = [0.0]
    keys = UnlockedKeys(lambda: now[0])
    with pytest.raises(ServerError) as wrong:
        keys.unlock("web1", path, "another passphrase", actor=1)
    assert wrong.value.code == "work_passphrase_wrong"
    assert keys.get("web1", actor=1) is None

    keys.unlock("web1", path, PASSPHRASE, actor=1)
    public = keys.get("web1", actor=1).export_public_key("openssh").decode().strip()
    # Only this key may have a terminal, for the shell (REM-02).
    assert folder.authorized_key(path) == f"restrict,pty {public}"
    # Another administrator, and another server, unlock for themselves.
    assert keys.get("web1", actor=2) is None
    assert keys.get("web2", actor=1) is None
    now[0] = 3600.0
    assert keys.get("web1", actor=1) is None

    keys.unlock("web1", path, PASSPHRASE, actor=1)
    keys.lock("web1", actor=1)
    assert keys.get("web1", actor=1) is None
    with pytest.raises(ServerError) as unreadable:
        keys.unlock("web1", path.parent / "none", "x", actor=1)
    assert unreadable.value.code == "work_key_unreadable"


@pytest.mark.parametrize(
    ("shell", "bash", "started"),
    [
        ("/bin/sh", True, "bash -l"),
        ("/usr/bin/dash", True, "bash -l"),
        ("/bin/sh", False, "sh -l"),
        ("/bin/bash", True, "bash -l"),
        ("/usr/bin/zsh", True, "zsh -l"),
    ],
)
def test_the_shell_completes_names_where_the_account_only_has_sh(tmp_path, shell, bash, started):
    """REM-02: Tab types a tab in the sh of Debian, which accounts get when none was chosen."""
    # The shells are found in this folder alone, and only print how they were started.
    names = {Path(shell).name} | ({"bash"} if bash else set())
    for name in names:
        file = tmp_path / name
        file.write_text(f'#!/bin/sh\necho "{name} $*"\n')
        file.chmod(0o755)
    environment = {"PATH": str(tmp_path), "SHELL": str(tmp_path / Path(shell).name)}
    done = subprocess.run(
        ["/bin/sh", "-c", LOGIN_SHELL], capture_output=True, text=True, env=environment, check=False
    )
    assert done.stdout.strip() == started


def test_only_the_runner_opens_a_work_session_and_only_the_api_runs_it():
    """SEC-01, AGT-04: scans, tools and automatic jobs have no way to a changing command."""
    source = Path(inspect.getfile(agent)).parent
    naming: dict[str, set[str]] = {"WorkSession": set(), "run_approved": set(), "WorkRunner": set()}
    naming |= {"open_terminal": set(), "WorkTerminals": set()}
    work, terminals = set(), set()
    for path in source.rglob("*.py"):
        if path.name == "__init__.py":
            continue
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            name = getattr(node, "id", getattr(node, "attr", getattr(node, "name", "")))
            relative = path.relative_to(source).as_posix()
            if name in naming:
                naming[name].add(relative)
            if isinstance(node, ast.Attribute) and node.attr == "work":
                work.add(relative)
            if isinstance(node, ast.Attribute) and node.attr == "terminals":
                terminals.add(relative)
    shells = "remediation/work_terminals.py"
    opening = {"access/work_session.py", "remediation/work_runner.py", shells}
    assert naming["WorkSession"] == opening | {"remediation/open_terminal.py"}
    assert naming["open_terminal"] == {"access/work_session.py", shells, "web/terminal_routes.py"}
    assert naming["WorkTerminals"] == {shells, "application.py"}
    assert terminals == {"application.py", "web/terminal_routes.py", "web/work_routes.py"}
    assert naming["run_approved"] == {"access/work_session.py", "remediation/work_runner.py"}
    assert naming["WorkRunner"] == {"remediation/work_runner.py", "application.py"}
    assert work == {"application.py", "web/work_routes.py"}
