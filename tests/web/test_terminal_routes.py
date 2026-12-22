"""REM-02: an administrator's own shell on a server, as its work account.

Only on the OpenSSH test server, as the user running the tests and without sudo.
"""

import asyncio
import json
import time
from uuid import uuid4

import psycopg
import pytest
from fastapi.testclient import TestClient

from agent.application import Application
from agent.remediation import RemediationError, TerminalEnd, work_terminals
from agent.storage import DatabaseError
from agent.users import Role
from agent.web import create_app

GUARD = {"X-Vuln-Agent": "1"}
PASSPHRASE = "a long passphrase"
SERVER = "/api/servers/web1"
SIZE = {"columns": 91, "rows": 33}
# The shell is this computer's, so what the test types stays out of its history.
QUIET = "unset HISTFILE; "


@pytest.fixture
def application(tmp_path, database, empty_database):
    return Application(tmp_path, database)


@pytest.fixture
def admin(application):
    return application.users.create_admin("admin").id


@pytest.fixture
def client(application, admin):
    app = create_app(application, hosts=["testserver"], production=False)
    with TestClient(app, headers=GUARD) as client:
        yield client


@pytest.fixture
def work(client, application, openssh):
    application.servers.add(openssh.server(user="scan-only"))
    form = {"user": openssh.user, "passphrase": PASSPHRASE}
    made = client.post(f"{SERVER}/work-account", json=form)
    openssh.authorized_keys.write_text(made.json()["authorized_key"] + "\n")
    client.post(f"{SERVER}/work-account/unlock", json={"passphrase": PASSPHRASE})
    return openssh


def _events(response):
    assert response.status_code == 200, response.text
    found = []
    for block in response.text.replace("\r\n", "\n").split("\n\n"):
        lines = dict(line.split(": ", 1) for line in block.splitlines() if ": " in line)
        if "event" in lines:
            found.append((lines["event"], json.loads(lines["data"])))
    return found


def _code(response):
    return response.status_code, response.json()["code"]


def _log(application):
    with application.database.transaction() as connection:
        return connection.execute(
            "SELECT action, reason, server, actor_id FROM work_terminal_events ORDER BY id"
        ).fetchall()


def test_an_administrator_types_in_a_real_terminal_and_only_the_session_is_recorded(
    client, application, work, admin
):
    opened = client.post(f"{SERVER}/terminals", json=SIZE)
    assert opened.status_code == 201, opened.text
    path = f"/api/terminals/{opened.json()['id']}"
    typed = f'{QUIET}cd /; tty; echo "$PWD-$(stty size)-$((40 + 2))"; : secret-word; exit\n'
    assert client.post(f"{path}/input", json={"text": typed}).status_code == 204
    events = _events(client.get(f"{path}/output"))
    printed = "".join(data["text"] for kind, data in events if kind == "output")
    assert "/-33 91-42" in printed and "/dev/pts/" in printed
    assert events[-1] == ("closed", {"reason": "ended"})

    assert _log(application) == [
        ("open", None, "web1", admin),
        ("close", "ended", "web1", admin),
    ]
    with application.database.transaction() as connection:
        rows = connection.execute("SELECT to_jsonb(e) FROM work_terminal_events e").fetchall()
    assert "secret-word" not in str(rows)
    assert _code(client.post(f"{path}/input", json={"text": "x"})) == (400, "terminal_gone")
    with (
        pytest.raises(psycopg.errors.InsufficientPrivilege),
        application.database.transaction() as connection,
    ):
        connection.execute("DELETE FROM work_terminal_events")


def test_no_shell_opens_with_the_key_locked_or_without_a_terminal(client, application, work):
    client.post(f"{SERVER}/work-account/lock")
    assert _code(client.post(f"{SERVER}/terminals", json=SIZE)) == (400, "work_key_locked")
    assert _log(application) == []
    client.post(f"{SERVER}/work-account/unlock", json={"passphrase": PASSPHRASE})
    # A line authorized before there was a shell allows no terminal.
    line = work.authorized_keys.read_text()
    work.authorized_keys.write_text(line.replace("restrict,pty ", "restrict "))
    assert _code(client.post(f"{SERVER}/terminals", json=SIZE)) == (400, "terminal_refused")
    assert [row[:2] for row in _log(application)] == [("open", None), ("close", "ended")]


def test_locking_the_key_closes_its_shells(client, application, work):
    terminal = client.post(f"{SERVER}/terminals", json=SIZE).json()["id"]
    client.post(f"{SERVER}/work-account/lock")
    assert _code(client.post(f"/api/terminals/{terminal}/input", json={"text": "x"})) == (
        400,
        "terminal_gone",
    )
    assert [row[:2] for row in _log(application)] == [("open", None), ("close", "closed")]


def _with_shell(application, admin, body):
    """Run `body` with a shell opened on a loop of its own."""

    async def run():
        terminals = application.terminals
        name = await terminals.open("web1", 80, 24, actor=admin)
        await body(terminals, name)

    asyncio.run(run())


async def _to_the_end(terminals, name, admin, **options):
    pieces = [piece async for piece in terminals.output(name, actor=admin, **options)]
    return pieces[-1]


def test_a_program_asks_and_the_shell_keeps_its_state(application, admin, work):
    """What an approved command cannot do (REM-01): answer, change folder, change the size."""

    async def body(terminals, name):
        printed = ""

        async def until(text):
            nonlocal printed
            while text not in printed:
                piece = await asyncio.wait_for(anext(output), 20)
                assert isinstance(piece, str), printed
                printed += piece

        def types(text):
            terminals.write(name, text, actor=admin)

        output = terminals.output(name, actor=admin)
        # Put together by the shell, so its echo of what was typed is not taken for the answer.
        types(f"{QUIET}cd /; echo rea''dy\n")
        await until("ready\r\n")
        types("read -r -p 'na''me? ' name\n")
        await until("name? ")
        types("한글\n")
        terminals.resize(name, 70, 20, actor=admin)
        types('echo "$PWD=$name=$(stty size)"\n')
        await until("/=한글=20 70")
        # Ctrl+C reaches the program, not only the shell.
        types("bash -c 'echo star\"\"ted; exec sleep 60'\n")
        await until("started\r\n")
        types("\x03")
        types("echo aft''er\n")
        await until("after\r\n")
        await terminals.close(name, actor=admin)
        assert [piece async for piece in output][-1] is TerminalEnd.CLOSED

    _with_shell(application, admin, body)


def test_control_characters_come_through_as_the_server_sent_them(client, work):
    """Newlines, progress lines, clearing and an editor's own screen are the terminal's to draw."""
    terminal = client.post(f"{SERVER}/terminals", json=SIZE).json()["id"]
    path = f"/api/terminals/{terminal}"
    # Joined by the shell, so its echo of what was typed is not taken for the answer.
    codes = r"a\nb\r\nc\r50%%\r99%%\033[2J\033[H\033[?1049h\033[31m\0\007\377\033[?1049l"
    text = f"{QUIET}printf '{codes}e''nd'; exit\n"
    client.post(f"{path}/input", json={"text": text})
    events = _events(client.get(f"{path}/output"))
    printed = "".join(data["text"] for kind, data in events if kind == "output")
    # The server's terminal turns a newline into CR LF; a byte that is no UTF-8 is replaced.
    drawn = "a\r\nb\r\r\nc\r50%\r99%\x1b[2J\x1b[H\x1b[?1049h\x1b[31m\0\x07\ufffd\x1b[?1049l"
    assert f"{drawn}end" in printed


def test_a_shell_is_only_its_own_administrators(application, admin, work):
    lee = application.users.approve(application.users.sign_up("lee").id, admin).id
    application.users.set_role(lee, Role.ADMIN, admin)

    async def body(terminals, name):
        for refused in (
            lambda: terminals.write(name, "id\n", actor=lee),
            lambda: terminals.resize(name, 80, 24, actor=lee),
            lambda: terminals.write(uuid4(), "id\n", actor=admin),
        ):
            with pytest.raises(RemediationError):
                refused()
        with pytest.raises(RemediationError):
            await _to_the_end(terminals, name, lee)
        await terminals.close(name, actor=lee)
        terminals.write(name, f"{QUIET}exit\n", actor=admin)
        assert await _to_the_end(terminals, name, admin) is TerminalEnd.ENDED

    _with_shell(application, admin, body)


def test_a_shell_ends_when_its_user_may_not_use_it_or_types_nothing(
    application, admin, work, monkeypatch
):
    monkeypatch.setattr(work_terminals, "CHECK_SECONDS", 0.05)

    async def signed_out(terminals, name):
        end = await _to_the_end(terminals, name, admin, signed_in=lambda: False)
        assert end is TerminalEnd.REFUSED

    async def idle(terminals, name):
        monkeypatch.setattr(work_terminals, "IDLE_SECONDS", 0)
        assert await _to_the_end(terminals, name, admin) is TerminalEnd.IDLE
        monkeypatch.undo()
        monkeypatch.setattr(work_terminals, "CHECK_SECONDS", 0.05)

    async def account_removed(terminals, name):
        application.remove_work_account("web1", actor=admin)
        assert await _to_the_end(terminals, name, admin) is TerminalEnd.REFUSED

    for body in (signed_out, idle, account_removed):
        _with_shell(application, admin, body)


def test_a_busy_database_holds_up_no_output_and_one_failed_look_ends_no_shell(
    application, admin, work, monkeypatch
):
    monkeypatch.setattr(work_terminals, "CHECK_SECONDS", 0.05)
    looks = []

    def signed_in():
        looks.append(len(looks))
        if len(looks) == 1:
            raise DatabaseError("busy")
        if len(looks) == 2:
            time.sleep(3)
        return True

    async def body(terminals, name):
        printed = ""
        output = terminals.output(name, actor=admin, signed_in=signed_in)
        started = None
        async for piece in output:
            if isinstance(piece, TerminalEnd):
                pytest.fail(f"The shell ended: {piece}")
            printed += piece
            if started is None:
                while len(looks) < 2:
                    await asyncio.sleep(0.01)
                started = time.monotonic()
                terminals.write(name, "echo still-$((40 + 2))\n", actor=admin)
            if "still-42" in printed:
                break
        assert time.monotonic() - started < 2.5, "printed while the look still waited"
        await output.aclose()

    _with_shell(application, admin, body)


def test_a_shell_nobody_can_be_told_to_use_any_more_ends(application, admin, work, monkeypatch):
    monkeypatch.setattr(work_terminals, "CHECK_SECONDS", 0.05)

    def signed_in():
        raise DatabaseError("gone")

    async def body(terminals, name):
        end = await _to_the_end(terminals, name, admin, signed_in=signed_in)
        assert end is TerminalEnd.REFUSED

    _with_shell(application, admin, body)


def test_a_shell_ends_with_the_page_that_shows_it(application, admin, work, monkeypatch):
    async def left(terminals, name):
        output = terminals.output(name, actor=admin)
        await anext(output)
        # Read by one page only.
        with pytest.raises(RemediationError):
            await anext(terminals.output(name, actor=admin))
        await output.aclose()

    async def never_read(terminals, name):
        for _ in range(200):
            if [row[1] for row in _log(application)].count("left") == 2:
                return
            await asyncio.sleep(0.05)
        pytest.fail("The shell stayed open")

    _with_shell(application, admin, left)
    assert _log(application)[-1][:2] == ("close", "left")
    monkeypatch.setattr(work_terminals, "READ_WITHIN_SECONDS", 0.05)
    _with_shell(application, admin, never_read)


def test_only_so_many_shells_are_open_at_once(application, admin, work, monkeypatch):
    monkeypatch.setattr(work_terminals, "MOST_OPEN", 1)

    async def body(terminals, name):
        with pytest.raises(RemediationError) as refused:
            await terminals.open("web1", 80, 24, actor=admin)
        assert refused.value.code == "terminal_too_many"
        await terminals.close(name, actor=admin)
        again = await terminals.open("web1", 80, 24, actor=admin)
        await terminals.close(again, actor=admin)

    _with_shell(application, admin, body)
