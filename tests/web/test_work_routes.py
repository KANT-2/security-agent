"""REM-01: an administrator approves each command, and it runs once as the work account.

Only on the OpenSSH test server, as the user running the tests and without sudo.
"""

import time

import psycopg
import pytest
from fastapi.testclient import TestClient

from agent.application import Application
from agent.remediation import MOST_SENT, RemediationError, WorkCommandState, WorkCommandStore
from agent.servers import ServerError
from agent.web import create_app

GUARD = {"X-Vuln-Agent": "1"}
PASSPHRASE = "a long passphrase"
WORK = "/api/servers/web1/work-account"


@pytest.fixture
def application(tmp_path, database, empty_database):
    return Application(tmp_path, database)


@pytest.fixture
def admin(application):
    return application.users.create_admin("admin")


@pytest.fixture
def client(application, admin):
    app = create_app(application, hosts=["testserver"], production=False)
    # Entered, so that a command goes on running between requests.
    with TestClient(app, headers=GUARD) as client:
        yield client


@pytest.fixture
def server(application, openssh):
    server = openssh.server(user="scan-only")
    application.servers.add(server)
    return server


@pytest.fixture
def work(client, server, openssh):
    """The work account, registered, authorized on the test server and unlocked."""
    form = {"user": openssh.user, "passphrase": PASSPHRASE}
    made = client.post(WORK, json=form)
    assert made.status_code == 201, made.text
    openssh.authorized_keys.write_text(made.json()["authorized_key"] + "\n")
    assert client.post(f"{WORK}/unlock", json={"passphrase": PASSPHRASE}).json()["unlocked"]


def _ended(client, command_id):
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        command = client.get(f"/api/commands/{command_id}").json()
        if command["state"] != "running":
            return command
        time.sleep(0.05)
    pytest.fail("The command did not end")


def _code(response):
    return response.status_code, response.json()["code"]


def test_an_approved_command_runs_once_and_is_recorded(client, application, work, admin, tmp_path):
    log = tmp_path / "log"
    text = f"echo ran >> '{log}'; echo done; exit 4"
    command = application.work_commands.propose("web1", text, "Upgrades openssl")
    [listed] = client.get("/api/servers/web1/commands").json()
    assert (listed["command"], listed["reason"]) == (text, "Upgrades openssl")
    assert listed["state"] == "waiting" and not log.exists()

    started = client.post(f"/api/commands/{command.id}/run")
    assert started.status_code == 202
    ended = _ended(client, command.id)
    assert (ended["state"], ended["exit_code"], ended["decided_by"]) == ("finished", 4, "admin")
    assert client.get(f"/api/commands/{command.id}/output").json() == {
        "text": "done\n",
        "cut": False,
        "most_sent": MOST_SENT,
    }

    assert _code(client.post(f"/api/commands/{command.id}/run")) == (400, "command_decided")
    assert _code(client.post(f"/api/commands/{command.id}/deny")) == (400, "command_decided")
    with pytest.raises(RemediationError):
        application.work_commands.start(command.id, actor=admin.id)
    assert log.read_text() == "ran\n"


def test_nothing_runs_without_an_approval_that_holds(
    client, application, work, admin, tmp_path, database
):
    """Denied, expired, locked, by an ordinary user, or for an account registered again."""
    log = tmp_path / "log"
    store = application.work_commands

    def propose():
        return store.propose("web1", f"touch '{log}'", "why").id

    denied = propose()
    assert client.post(f"/api/commands/{denied}/deny").json()["state"] == "denied"
    assert _code(client.post(f"/api/commands/{denied}/run")) == (400, "command_decided")

    kim = application.users.approve(application.users.sign_up("kim").id, admin.id)
    waiting = propose()
    with pytest.raises(RemediationError):
        store.start(waiting, actor=kim.id)
    assert store.get(waiting).state is WorkCommandState.WAITING

    client.post(f"{WORK}/lock")
    assert _code(client.post(f"/api/commands/{waiting}/run")) == (400, "work_key_locked")
    client.post(f"{WORK}/unlock", json={"passphrase": PASSPHRASE})

    old = WorkCommandStore(database, valid_for=application.work_commands.valid_for * 0)
    assert old.get(waiting).state is WorkCommandState.EXPIRED
    with pytest.raises(RemediationError) as expired:
        old.start(waiting, actor=admin.id)
    assert expired.value.code == "command_expired"

    user = application.work_accounts.get("web1").user
    assert client.delete(WORK).status_code == 204
    client.post(WORK, json={"user": user, "passphrase": PASSPHRASE})
    client.post(f"{WORK}/unlock", json={"passphrase": PASSPHRASE})
    assert _code(client.post(f"/api/commands/{waiting}/run")) == (400, "command_expired")
    with pytest.raises(RemediationError):
        store.start(waiting, actor=admin.id)
    assert _code(client.post("/api/commands/999/run")) == (400, "command_missing")
    assert not log.exists()


def test_a_server_that_cannot_be_reached_leaves_the_approval_unspent(
    client, application, work, openssh
):
    command = application.work_commands.propose("web1", "true", "why")
    openssh.authorized_keys.write_text("")
    refused = client.post(f"/api/commands/{command.id}/run")
    assert (refused.status_code, refused.json()["reason"]) == (502, "connection failed")
    assert client.get(f"/api/commands/{command.id}").json()["state"] == "waiting"


def test_a_command_whose_process_is_gone_is_unknown_and_never_runs_again(
    client, application, work, admin
):
    """The web server was restarted while it ran."""
    command = application.work_commands.propose("web1", "true", "why")
    application.work_commands.start(command.id, actor=admin.id)
    assert client.get(f"/api/commands/{command.id}").json()["state"] == "unknown"
    assert _code(client.post(f"/api/commands/{command.id}/run")) == (400, "command_decided")
    assert _code(client.get(f"/api/commands/{command.id}/output")) == (400, "command_output_gone")


def test_output_is_shown_while_it_runs_and_dropped_an_hour_after(client, application, work):
    now = [0.0]
    application.work.clock = lambda: now[0]
    command = application.work_commands.propose("web1", "echo first; sleep 1; echo last", "why")
    assert client.post(f"/api/commands/{command.id}/run").json()["state"] == "running"
    path = f"/api/commands/{command.id}/output"
    deadline = time.monotonic() + 10
    while not client.get(path).json()["text"] and time.monotonic() < deadline:
        time.sleep(0.05)
    assert client.get(path).json()["text"] == "first\n"
    _ended(client, command.id)
    assert client.get(path).json()["text"] == "first\nlast\n"
    now[0] = 3600.0
    assert _code(client.get(path)) == (400, "command_output_gone")


def test_only_the_output_of_a_command_that_ended_can_be_sent(client, application, work):
    """SEC-04: what an administrator sends is kept as long as the output, and no longer."""
    now = [0.0]
    application.work.clock = lambda: now[0]
    command = application.work_commands.propose("web1", "sleep 1; printf 'a\\033b'", "why")
    path = f"/api/commands/{command.id}"

    def send(text):
        return client.post(f"{path}/send", json={"text": text})

    assert _code(send("early")) == (400, "command_not_ended")
    client.post(f"{path}/run")
    assert _code(send("early")) == (400, "command_not_ended")
    _ended(client, command.id)
    # A character nobody sees is shown as the model would read it.
    assert client.get(f"{path}/output").json()["text"] == "a\ufffdb"
    assert _code(send(" \n")) == (400, "command_output_blank")
    assert _code(send("x" * (MOST_SENT + 1))) == (400, "command_output_long")
    assert application.work.sent(command.id) is None
    assert send("x" * MOST_SENT).status_code == 204
    assert application.work.sent(command.id) == "x" * MOST_SENT
    now[0] = 3600.0
    assert application.work.sent(command.id) is None
    assert _code(send("late")) == (400, "command_output_gone")


def test_work_accounts_are_registered_apart_from_the_scan_account(
    client, application, server, tmp_path, postgres
):
    keys = tmp_path / "keys"
    assert client.get(WORK).json() == {"user": None, "authorized_key": None, "unlocked": False}
    with pytest.raises(RemediationError) as none:
        application.work_commands.propose("web1", "true", "why")
    assert none.value.code == "work_account_missing"

    refused = [
        ({"user": "scan-only", "passphrase": PASSPHRASE}, "work_account_same"),
        ({"user": "a b", "passphrase": PASSPHRASE}, "work_account_invalid"),
        ({"user": "fixer", "passphrase": "short"}, "work_passphrase_length"),
    ]
    for form, code in refused:
        assert _code(client.post(WORK, json=form)) == (400, code)
        assert not keys.exists() or not list(keys.iterdir())

    form = {"user": "fixer", "passphrase": PASSPHRASE}
    made = client.post(WORK, json=form).json()
    assert made["user"] == "fixer" and not made["unlocked"]
    assert made["authorized_key"].startswith("restrict,pty ssh-ed25519 ")
    assert _code(client.post(WORK, json=form)) == (400, "work_account_taken")
    assert len(list(keys.iterdir())) == 2
    wrong = client.post(f"{WORK}/unlock", json={"passphrase": "not the passphrase"})
    assert _code(wrong) == (400, "work_passphrase_wrong")

    # Removing the server takes the account and its key along.
    assert client.delete("/api/servers/web1").status_code == 204
    assert not list(keys.iterdir())
    with pytest.raises(ServerError):
        application.work_accounts.get("web1")
    with psycopg.connect(postgres.owner_url) as owner:
        events = owner.execute(
            "SELECT server, account, action FROM work_account_events ORDER BY id"
        ).fetchall()
    assert events == [("web1", "fixer", "register"), ("web1", "fixer", "remove")]


def test_nobody_approves_without_an_administrator(application, server):
    app = create_app(application, hosts=["testserver"], production=False)
    client = TestClient(app, headers=GUARD)
    assert _code(client.post("/api/commands/1/run")) == (403, "no_admin")
    assert _code(client.post(WORK, json={"user": "a", "passphrase": PASSPHRASE})) == (
        403,
        "no_admin",
    )


@pytest.mark.parametrize(
    "statement",
    [
        "UPDATE work_commands SET command = 'x'",
        "DELETE FROM work_command_decisions",
        "UPDATE work_command_ends SET exit_code = 0",
        "DELETE FROM work_account_events",
    ],
)
def test_the_record_cannot_be_rewritten_by_the_agent(database, statement):
    with pytest.raises(psycopg.errors.InsufficientPrivilege), database.transaction() as connection:
        connection.execute(statement)
